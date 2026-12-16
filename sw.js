// Service worker for the password-protected site (see tools/deploy/README.md).
// Every game file is stored encrypted under x/ with a content-derived name; x/index (also encrypted)
// maps each path (index.html, assets/..., pacific/...) to its blob. Once the password page has saved
// the key in IndexedDB, this worker answers the game's requests with the decrypted files.
'use strict';
const SALT = 'pzU9szID7c81mB4gxGzS8A==';
const MIME = {
  html: 'text/html; charset=utf-8', js: 'text/javascript', css: 'text/css', json: 'application/json',
  webmanifest: 'application/manifest+json', png: 'image/png', webp: 'image/webp', jpg: 'image/jpeg',
  svg: 'image/svg+xml', ico: 'image/x-icon', mp3: 'audio/mpeg', wav: 'audio/wav', ogg: 'audio/ogg',
  xml: 'text/xml', txt: 'text/plain',
};
const BLOBS = 'gate-blobs';

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('message', e => {
  if (e.data === 'keys') { key = null; index = null; }
  if (e.data === 'status' && e.ports[0]) e.waitUntil(status().then(s => e.ports[0].postMessage(s)));
});

function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('gate', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('keys');
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
}
async function idbDo(mode, fn) {
  const db = await idb();
  return new Promise((res, rej) => {
    const q = fn(db.transaction('keys', mode).objectStore('keys'));
    q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error);
  });
}

let key = null;    // CryptoKey (AES-GCM) once read from IndexedDB
let index = null;  // Promise<{ [path]: [blobName, gzipped, size] }>
let keyRead = '', lastError = '';  // for the password page's report

// the password page saves the key as raw bytes (see gate.html)
async function getKey(fresh) {
  if (!key || fresh) {
    key = null;
    try {
      const v = await idbDo('readonly', s => s.get('k'));
      // v.key: a CryptoKey saved by the earlier password page, still used where the browser reads it back
      keyRead = !v ? 'none' : v.salt !== SALT ? 'other password' : v.raw ? 'ok' : v.key ? 'ok, old format' : 'unreadable';
      if (v && v.salt === SALT) key = v.raw ? await crypto.subtle.importKey('raw', v.raw, 'AES-GCM', false, ['decrypt']) : v.key || null;
    } catch (err) { keyRead = 'error ' + (err && err.name || err); }
  }
  return key;
}
async function status() {
  const k = await getKey(true);
  let files = 'not tried';
  if (k) files = await readFile(k, 'index.html', true).then(b => b ? 'ok ' + b.byteLength : 'missing', err => 'error ' + (err && err.message || err));
  return { worker: self.location.search, key: keyRead, files, lastError };
}
const forget = () => { key = null; index = null; return idbDo('readwrite', s => s.delete('k')).catch(() => {}); };

const scope = () => new URL(self.registration.scope);
const decrypt = (k, buf) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12) }, k, buf.slice(12));
const gunzip = buf => new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();

function getIndex(k, fresh) {
  if (!index || fresh) {
    const p = (async () => {
      const r = await fetch(new URL('x/index', scope()), { cache: 'no-cache' });
      if (!r.ok) throw new Error('x/index: HTTP ' + r.status);
      const f = JSON.parse(new TextDecoder().decode(await decrypt(k, await r.arrayBuffer()))).f;
      prune(f);
      return f;
    })();
    index = p;
    p.catch(() => { if (index === p) index = null; });
  }
  return index;
}

// blobs are immutable (named by content), so they are kept in Cache Storage; drop the ones a new index no longer uses
async function getBlob(name) {
  const url = new URL('x/' + name, scope()).href;
  const cache = await caches.open(BLOBS);
  let r = await cache.match(url);
  if (!r) {
    r = await fetch(url);
    if (!r.ok) throw new Error('x/' + name + ': HTTP ' + r.status);
    await cache.put(url, r.clone()).catch(() => {}); // storage full: still serve it
  }
  return r.arrayBuffer();
}
let pruned = false;
async function prune(f) {
  if (pruned) return; pruned = true;
  const used = new Set(Object.values(f).map(e => e[0]));
  const cache = await caches.open(BLOBS);
  for (const req of await cache.keys()) if (!used.has(req.url.split('/').pop())) await cache.delete(req);
}

// decrypted media kept for the audio element's range requests
const media = new Map();
async function readFile(k, path, fresh) {
  const e = (await getIndex(k, fresh))[path];
  if (!e) return null;
  if (media.has(e[0])) return media.get(e[0]);
  const p = (async () => {
    const plain = await decrypt(k, await getBlob(e[0]));
    return e[1] ? gunzip(plain) : plain;
  })();
  if (/\.(mp3|wav|ogg)$/i.test(path)) {
    media.set(e[0], p); p.catch(() => media.delete(e[0]));
    while (media.size > 3) media.delete(media.keys().next().value);
  }
  return p;
}

function respond(req, path, buf) {
  const h = { 'Content-Type': MIME[path.split('.').pop().toLowerCase()] || 'application/octet-stream', 'Accept-Ranges': 'bytes' };
  const size = buf.byteLength;
  const m = /^bytes=(\d*)-(\d*)$/.exec((req.headers.get('Range') || '').trim());
  if (m && (m[1] || m[2])) {
    let start, end;
    if (m[1] === '') { start = Math.max(0, size - Number(m[2])); end = size - 1; }
    else { start = Number(m[1]); end = m[2] === '' ? size - 1 : Math.min(Number(m[2]), size - 1); }
    if (start >= size || start > end) return new Response(null, { status: 416, headers: { 'Content-Range': `bytes */${size}` } });
    return new Response(buf.slice(start, end + 1), { status: 206,
      headers: { ...h, 'Content-Range': `bytes ${start}-${end}/${size}`, 'Content-Length': String(end - start + 1) } });
  }
  return new Response(buf, { headers: { ...h, 'Content-Length': String(size) } });
}

async function serve(req, url, rel) {
  const nav = req.mode === 'navigate';
  if (nav && url.searchParams.has('lock')) { await forget(); return fetch(req); }
  const k = await getKey(nav);
  if (!k) return fetch(req); // no key yet: the password page
  try {
    const path = rel === '' || rel.endsWith('/') ? rel + 'index.html' : rel;
    const buf = await readFile(k, path, nav);
    if (buf) return respond(req, path, buf);
    if (nav && (await getIndex(k))[rel + '/index.html']) return Response.redirect(new URL(url.pathname + '/' + url.search, url).href, 301);
    return nav ? fetch(req) : new Response('Not found', { status: 404 });
  } catch (err) {
    lastError = rel + ': ' + (err && err.message || err);
    if (err && err.name === 'OperationError') await forget(); // the saved key no longer opens the files
    if (nav) return fetch(req);
    return new Response(String(err), { status: 500 });
  }
}

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url), s = scope();
  if (url.origin !== s.origin || !url.pathname.startsWith(s.pathname)) return;
  const rel = decodeURIComponent(url.pathname.slice(s.pathname.length));
  if (rel === 'sw.js' || rel.startsWith('x/')) return;
  e.respondWith(serve(req, url, rel));
});
