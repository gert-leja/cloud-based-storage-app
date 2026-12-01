(() => {
'use strict';
// ===== Crypto: everything below runs in the browser. The server never sees keys or plaintext. =====
const enc = new TextEncoder(), dec = new TextDecoder();
const CH = 4 * 1024 * 1024, OVER = 28; // must match lib/config.js
const b64 = u8 => btoa(String.fromCharCode(...u8));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const hex = u8 => [...u8].map(x => x.toString(16).padStart(2, '0')).join('');
const cat = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };

async function derive(password, saltB64) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unb64(saltB64), iterations: 600000 }, base, 512));
  const kek = await crypto.subtle.importKey('raw', bits.slice(32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  return { secret: b64(bits.slice(0, 32)), kek };
}
async function seal(key, data, aad) {
  const iv = rand(12);
  return cat(iv, new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(aad) }, key, data)));
}
async function open(key, blob, aad) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: blob.slice(0, 12), additionalData: enc.encode(aad) }, key, blob.slice(12)));
}
const asKey = raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
const unwrapVault = async (kek, wrapped) => asKey(await open(kek, unb64(wrapped), 'enviro-vault'));

// ===== State & helpers =====
// iPhones/iPads struggle when the photo library hands over hundreds of items at once, so one gallery
// selection is capped there. Everything queued still uploads one file after another.
const IOS = /iPad|iPhone|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const PICK_LIMIT = IOS ? 100 : Infinity;
const API_TIMEOUT = 60000, CHUNK_TIMEOUT = 300000;   // a stalled request is cancelled and retried instead of freezing the queue
const state = { me: null, master: null, view: 'home', files: [], bin: [], q: '', used: 0, quota: 0, binDays: 30,
  uploads: [], toast: '', job: null, thumbnailBatch: null, running: false, lastRefresh: 0, selecting: false, sel: new Set(), pressedAt: 0 };
const urlCache = new Map();

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, '');
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) el.append(k.nodeType ? k : document.createTextNode(String(k)));
  return el;
}
const ICONS = {
  files: '<path d="M4 6a2 2 0 0 1 2-2h4l2 2h6a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2z"/>',
  photos: '<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="9" cy="10" r="1.6"/><path d="m21 16-5-5-8 8"/>',
  bin: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12M9 7V4h6v3"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  up: '<path d="M12 16V4M7 9l5-5 5 5M4 20h16"/>',
  down: '<path d="M12 4v12M7 11l5 5 5-5M4 20h16"/>',
  trash: '<path d="M4 7h16M6 7l1 12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2l1-12M9 7V4h6v3"/>',
  undo: '<path d="M9 14 4 9l5-5"/><path d="M4 9h10a6 6 0 0 1 0 12h-3"/>',
  x: '<path d="M6 6l12 12M18 6 6 18"/>',
  doc: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>',
  play: '<path d="M8 5v14l11-7z"/>',
  home: '<path d="M4 11l8-7 8 7v9a1 1 0 0 1-1 1h-4v-6H9v6H5a1 1 0 0 1-1-1z"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  about: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.01"/>',
};
const icon = n => { const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('class', 'i'); s.setAttribute('aria-hidden', 'true'); s.innerHTML = ICONS[n]; return s; };
const fmtSize = n => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(0) + ' KB' : n < 1073741824 ? (n / 1048576).toFixed(1) + ' MB' : (n / 1073741824).toFixed(2) + ' GB';
const fmtDate = t => new Date(t).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
const isImg = t => /^image\/(png|jpe?g|gif|webp|avif|bmp|svg\+xml|heic|heif|heic-sequence|heif-sequence)$/.test(t || '');
// Some browsers report no type for HEIC/MOV etc., so fall back to the file extension.
const EXT = { heic: 'image/heic', heif: 'image/heif', jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', gif: 'image/gif', webp: 'image/webp', avif: 'image/avif', bmp: 'image/bmp', svg: 'image/svg+xml', mov: 'video/quicktime', mp4: 'video/mp4', m4v: 'video/mp4', webm: 'video/webm', ogv: 'video/ogg', mkv: 'video/x-matroska', avi: 'video/x-msvideo' };
const typeFromName = n => EXT[(String(n).split('.').pop() || '').toLowerCase()] || '';
const thumbnailType = f => /^(image|video)\//.test(f.m.type) ? f.m.type : typeFromName(f.m.name);
const isVid = t => /^video\/(mp4|webm|ogg|quicktime)$/.test(t || '');
const isAud = t => /^audio\/(mpeg|mp3|ogg|wav|webm|mp4|aac|flac)$/.test(t || '');
const $app = () => document.getElementById('app');

async function api(path, opts = {}) {
  const ac = opts.signal ? null : new AbortController(), ms = opts.timeout === undefined ? API_TIMEOUT : opts.timeout;
  const timer = ac && ms ? setTimeout(() => ac.abort(), ms) : null;
  let r;
  try {
    r = await fetch(path, { credentials: 'same-origin', method: opts.method, body: opts.json ? JSON.stringify(opts.json) : opts.body, signal: opts.signal || ac.signal,
      headers: { 'X-Enviro': '1', ...(opts.json ? { 'Content-Type': 'application/json' } : {}), ...(opts.headers || {}) } });
  } finally { clearTimeout(timer); }
  if (r.status === 401 && state.me && path !== '/api/login') { lock(true); const e = new Error('Your session expired. Sign in again.'); e.status = 401; throw e; }
  if (!r.ok) { let m = 'Request failed'; try { m = (await r.json()).error || m; } catch {} const e = new Error(m); e.status = r.status; throw e; }
  return r;
}
const getJSON = async (p, o) => (await api(p, o)).json();
// Network drops and server hiccups are retried with a growing pause (and we wait for the connection to
// come back); real errors (quota, auth, bad request) fail straight away. Every call we retry is safe to repeat.
const pause = ms => new Promise(r => setTimeout(r, ms));
const retryable = e => !e.status || e.status >= 500;
function waitOnline() {
  if (navigator.onLine !== false) return Promise.resolve();
  return new Promise(res => { const done = () => { removeEventListener('online', done); clearTimeout(t); res(); }; const t = setTimeout(done, 120000); addEventListener('online', done); });
}
function waitVisible() {
  if (!document.hidden) return Promise.resolve();
  return new Promise(res => { const done = () => { if (!document.hidden) { document.removeEventListener('visibilitychange', done); res(); } }; document.addEventListener('visibilitychange', done); });
}
async function retry(fn, tries = 6) {
  for (let i = 0; ; i++) {
    try { return await fn(); }
    catch (e) { if (!retryable(e) || i >= tries - 1) throw e; await waitOnline(); await waitVisible(); await pause(Math.min(1000 * 2 ** i, 15000)); }
  }
}
function lock(full) { urlCache.forEach(p => p.then(u => URL.revokeObjectURL(u)).catch(() => {})); urlCache.clear(); resetThumbnailObserver(); unsupportedThumbnails.clear(); thumbnailTasks.clear(); state.master = null; state.sel.clear(); state.selecting = false; state.uploads = []; state.job = null; state.thumbnailBatch = null; if (full) state.me = null; render(); }

// ===== Auth screens =====
const EARLY_BUILD = 'This is an early build. Expect possible shutdowns or downtime during working days, and be aware that files could become corrupted. Keep a separate copy of anything important.';
const disclaimer = () => h('p', { class: 'warn', role: 'note' }, h('b', {}, 'Early build: '), EARLY_BUILD.replace('This is an early build. ', ''));
const brand = () => h('div', { class: 'brand' }, h('img', { src: '/logo.svg', alt: '' }), h('div', {}, h('b', {}, 'Enviro'), h('small', {}, 'Private cloud storage')));
const field = (label, props) => h('label', { class: 'field' }, h('span', {}, label), h('input', props));

function loginView() {
  const err = h('p', { class: 'msg', role: 'alert' });
  const u = field('Username', { type: 'text', autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', required: true });
  const p = field('Password', { type: 'password', autocomplete: 'current-password', required: true });
  const btn = h('button', { class: 'btn primary', type: 'submit' }, 'Sign in');
  const form = h('form', {}, u, p, err, btn);
  form.addEventListener('submit', async e => {
    e.preventDefault(); btn.disabled = true; err.textContent = ''; err.className = 'msg info'; err.textContent = 'Unlocking…';
    try {
      const name = u.querySelector('input').value.trim().toLowerCase(), pw = p.querySelector('input').value;
      const { salt } = await getJSON('/api/salt?u=' + encodeURIComponent(name));
      const { secret, kek } = await derive(pw, salt);
      state.me = await getJSON('/api/login', { method: 'POST', json: { u: name, secret } });
      if (state.me.wrapped) state.master = await unwrapVault(kek, state.me.wrapped);
      history.replaceState(null, '', '/'); render();
    } catch (ex) { err.className = 'msg'; err.textContent = ex.message; btn.disabled = false; }
  });
  const card = h('div', { class: 'auth-card' }, brand(), h('h1', {}, 'Sign in'), h('p', {}, 'Your files are encrypted in your browser before they leave this device.'), form, disclaimer());
  return h('div', { class: 'auth' }, card);
}

function setupView() {
  const err = h('p', { class: 'msg', role: 'alert' });
  const a = field('New password (12+ characters)', { type: 'password', autocomplete: 'new-password', minlength: 12, required: true });
  const b = field('Repeat new password', { type: 'password', autocomplete: 'new-password', minlength: 12, required: true });
  const btn = h('button', { class: 'btn primary', type: 'submit' }, 'Create my vault');
  const form = h('form', {}, h('div', { class: 'note' }, 'This password creates your encryption key. If you forget it, your files cannot be recovered — not even by the server administrator.'), a, b, err, btn);
  form.addEventListener('submit', async e => {
    e.preventDefault(); err.textContent = '';
    const p1 = a.querySelector('input').value, p2 = b.querySelector('input').value;
    if (p1 !== p2) { err.textContent = 'Passwords don’t match.'; return; }
    btn.disabled = true; err.className = 'msg info'; err.textContent = 'Creating your vault…';
    try {
      const salt = b64(rand(16)), { secret, kek } = await derive(p1, salt), raw = rand(32);
      const wrapped = b64(await seal(kek, raw, 'enviro-vault'));
      await api('/api/vault', { method: 'PUT', json: { salt, secret, wrapped } });
      state.me.salt = salt; state.me.wrapped = wrapped; state.master = await asKey(raw); render();
    } catch (ex) { err.className = 'msg'; err.textContent = ex.message; btn.disabled = false; }
  });
  return h('div', { class: 'auth' }, h('div', { class: 'auth-card' }, brand(), h('h1', {}, 'Welcome, ' + state.me.user), h('p', {}, 'Choose your own password to finish setting up.'), form, disclaimer(), signOutLink()));
}

function unlockView() {
  const err = h('p', { class: 'msg', role: 'alert' });
  const p = field('Vault password', { type: 'password', autocomplete: 'current-password', required: true });
  const btn = h('button', { class: 'btn primary', type: 'submit' }, 'Unlock');
  const form = h('form', {}, p, err, btn);
  form.addEventListener('submit', async e => {
    e.preventDefault(); btn.disabled = true; err.className = 'msg info'; err.textContent = 'Unlocking…';
    try { const { kek } = await derive(p.querySelector('input').value, state.me.salt); state.master = await unwrapVault(kek, state.me.wrapped); render(); }
    catch { err.className = 'msg'; err.textContent = 'Incorrect password.'; btn.disabled = false; }
  });
  return h('div', { class: 'auth' }, h('div', { class: 'auth-card' }, brand(), h('h1', {}, 'Unlock your files'), h('p', {}, 'Signed in as ' + state.me.user + '. Enter your password to decrypt your files.'), form, signOutLink()));
}
const signOutLink = () => h('button', { class: 'linkbtn', type: 'button', onclick: signOut }, 'Sign out');
async function signOut() { try { await api('/api/logout', { method: 'POST' }); } catch {} lock(true); }

// ===== Files: decrypt metadata, upload, download =====
async function readMeta(f) {
  try { f.m = JSON.parse(dec.decode(await open(state.master, unb64(f.meta), 'meta:' + f.id))); }
  catch { f.m = { name: '(unreadable)', type: '', size: 0 }; }
  f.m.type = f.m.type || typeFromName(f.m.name);
  return f;
}
async function refresh() {
  try {
    const [a, b] = await Promise.all([getJSON('/api/files'), getJSON('/api/files?bin=1')]);
    state.files = await Promise.all(a.files.map(readMeta)); state.bin = await Promise.all(b.files.map(readMeta));
    state.used = a.used; state.quota = a.quota; state.binDays = a.binDays;
    const ids = new Set([...state.files, ...state.bin].map(f => f.id));
    for (const id of [...state.sel]) if (!ids.has(id)) state.sel.delete(id);
  } catch (e) { toast(e.message); }
  state.lastRefresh = Date.now();
  renderMain(); renderMeter(); if (state.selecting) renderTop();
}
async function fetchFile(f, onProgress) {
  const key = state.master;
  const parts = [];
  for (let i = 0; i < f.chunks; i++) {
    const buf = await retry(async () => {
      if (state.master !== key) throw Object.assign(new Error('Vault locked'), { status: 401 });
      const ac = new AbortController(), t = setTimeout(() => ac.abort(), CHUNK_TIMEOUT);
      try { return new Uint8Array(await (await api(`/api/files/${f.id}/chunks/${i}`, { signal: ac.signal })).arrayBuffer()); } finally { clearTimeout(t); }
    });
    if (state.master !== key) throw new Error('Vault locked');
    parts.push(await open(key, buf, `${f.id}:${i}:${f.chunks}`));
    onProgress && onProgress((i + 1) / f.chunks);
  }
  return parts;
}
function blobUrl(f) {
  if (!urlCache.has(f.id)) urlCache.set(f.id, fetchFile(f).then(p => URL.createObjectURL(new Blob(p, { type: f.m.type }))));
  return urlCache.get(f.id);
}
const thumbnailPath = id => `/api/files/${id}/thumbnail`;
const thumbnailAAD = id => 'thumbnail:' + id;
const THUMBNAIL_TYPE = 'image/jpeg';
const MAX_THUMBNAIL = 64 * 1024;
function thumbnailUrl(id) {
  const cacheKey = thumbnailAAD(id);
  if (!urlCache.has(cacheKey)) {
    const key = state.master;
    const pending = api(thumbnailPath(id))
      .then(r => r.arrayBuffer())
      .then(bytes => open(key, new Uint8Array(bytes), cacheKey))
      .then(bytes => URL.createObjectURL(new Blob([bytes], { type: THUMBNAIL_TYPE })))
      .catch(error => {
        if (urlCache.get(cacheKey) === pending) urlCache.delete(cacheKey);
        throw error;
      });
    urlCache.set(cacheKey, pending);
  }
  return urlCache.get(cacheKey);
}
async function saveThumbnail(id, media, key) {
  if (!key || state.master !== key) return 0;
  const width = media.naturalWidth;
  const height = media.naturalHeight;
  const side = Math.min(width, height);
  if (!side) return 0;
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = Math.min(320, side);
  let thumbnail;
  try {
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('The browser ran out of canvas resources');
    ctx.fillStyle = '#fff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(media, (width - side) / 2, (height - side) / 2, side, side,
      0, 0, canvas.width, canvas.height);
    const encode = quality => new Promise(resolve => canvas.toBlob(resolve, THUMBNAIL_TYPE, quality));
    thumbnail = await encode(0.8);
    if (thumbnail?.size > MAX_THUMBNAIL) thumbnail = await encode(0.6);
    if (!thumbnail || thumbnail.type !== THUMBNAIL_TYPE || thumbnail.size > MAX_THUMBNAIL)
      throw new Error('The browser couldn’t encode a small enough JPEG');
  } finally {
    canvas.width = canvas.height = 0;
  }
  const body = await seal(key, new Uint8Array(await thumbnail.arrayBuffer()), thumbnailAAD(id));
  if (state.master !== key) return 0;
  await retry(() => {
    if (state.master !== key) throw Object.assign(new Error('Vault locked'), { status: 401 });
    return api(thumbnailPath(id), { method: 'PUT', body, timeout: API_TIMEOUT, headers: { 'Content-Type': 'application/octet-stream' } });
  }, 3);
  return body.byteLength;
}
async function saveUploadThumbnail(id, file, type, key) {
  if (!isImg(type) || state.master !== key) return 0;
  let url;
  const image = new Image();
  try {
    url = URL.createObjectURL(file.type === type ? file : file.slice(0, file.size, type));
    image.src = url;
    await image.decode();
    return await saveThumbnail(id, image, key);
  } catch { return 0; } // A thumbnail is optional even if the original uploads successfully.
  finally { image.removeAttribute('src'); if (url) URL.revokeObjectURL(url); }
}
function markAccessed(f) { f.accessed = Date.now(); api(`/api/files/${f.id}/access`, { method: 'POST' }).catch(() => {}); }
async function download(f) {
  markAccessed(f);
  try {
    toast('Decrypting ' + f.m.name + '…');
    const url = URL.createObjectURL(new Blob(await fetchFile(f), { type: 'application/octet-stream' }));
    const a = h('a', { href: url, download: f.m.name }); document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  } catch (e) { toast('Download failed: ' + e.message); }
}
const isPending = u => u.status === 'wait' || u.status === 'active';
async function uploadOne(up) {
  const file = up.file, key = state.master; up.status = 'active'; renderUploads();
  let id = null;
  try {
    if (state.used + file.size > state.quota) throw new Error('Not enough storage space');
    id = hex(rand(16)); const chunks = Math.max(1, Math.ceil(file.size / CH));
    const type = file.type || typeFromName(file.name);
    const meta = b64(await seal(state.master, enc.encode(JSON.stringify({ name: file.name, type, size: file.size, mtime: file.lastModified })), 'meta:' + id));
    await retry(() => api('/api/files', { method: 'POST', json: { id, size: file.size + chunks * OVER, chunks, meta } }));
    for (let i = 0; i < chunks; i++) {
      const plain = new Uint8Array(await file.slice(i * CH, (i + 1) * CH).arrayBuffer());
      const body = await seal(state.master, plain, `${id}:${i}:${chunks}`);
      await retry(() => api(`/api/files/${id}/chunks/${i}`, { method: 'PUT', body, timeout: CHUNK_TIMEOUT, headers: { 'Content-Type': 'application/octet-stream' } }));
      up.pct = (i + 1) / chunks; renderUploads();
    }
    await retry(() => api(`/api/files/${id}/complete`, { method: 'POST' }));
    const thumbnailSize = await saveUploadThumbnail(id, file, type, key);
    up.status = 'done';
    if (state.master === key) state.used += file.size + chunks * OVER + thumbnailSize;
  } catch (e) {
    up.status = 'err'; up.err = e.message;
    if (id) api(`/api/files/${id}`, { method: 'DELETE' }).catch(() => {});   // free the half-uploaded file and its reserved space
  }
  if (up.status === 'done') up.file = null;   // failed ones keep the file so "Retry failed" works
  renderUploads();
}
function enqueue(files) {
  for (const file of files) state.uploads.push({ name: file.name, file, status: 'wait', pct: 0 });
  renderUploads(); runQueue();
}
let wake = null;
async function keepAwake(on) {   // iOS pauses uploads when the screen locks; ask it not to (Safari 16.4+)
  try {
    if (on && !wake && 'wakeLock' in navigator && !document.hidden) { wake = await navigator.wakeLock.request('screen'); wake.addEventListener('release', () => { wake = null; }); }
    else if (!on && wake) { const w = wake; wake = null; await w.release(); }
  } catch { wake = null; }
}
document.addEventListener('visibilitychange', () => { if (!document.hidden && state.running) keepAwake(true); });
async function runQueue() {
  if (state.running) return; state.running = true; keepAwake(true);
  try {
    for (;;) {
      if (!state.master) { state.uploads = []; break; }
      const up = state.uploads.find(u => u.status === 'wait');
      if (up) { await uploadOne(up); if (Date.now() - state.lastRefresh > 5000) await refresh(); continue; }
      await refresh();                                              // queue drained: show the new files
      if (!state.uploads.some(u => u.status === 'wait')) break;     // files added during that refresh are picked up, never left waiting.
    }                                                               // (no await between this check and 'running = false', so nothing can slip in)
  } finally { state.running = false; keepAwake(false); }
  setTimeout(() => { if (!state.uploads.some(isPending)) { state.uploads = state.uploads.filter(u => u.status === 'err'); renderUploads(); } }, 2500);
}
function retryFailed() {
  state.uploads.forEach(u => { if (u.status === 'err' && u.file) { u.status = 'wait'; u.pct = 0; u.err = null; } });
  renderUploads(); runQueue();
}

// ===== Shell =====
const NAV = [['home', 'Home'], ['files', 'Files'], ['photos', 'Photos'], ['bin', 'Bin'], ['about', 'About'], ['settings', 'Settings']];
function render() {
  const root = $app(); root.replaceChildren();
  if (!state.me) return root.append(loginView());
  if (!state.me.wrapped) return root.append(setupView());
  if (!state.master) return root.append(unlockView());
  const mk = cls => NAV.map(([id, label]) => h('button', { class: `nav ${state.view === id ? 'on' : ''}`, 'data-v': id, onclick: () => { state.view = id; state.q = ''; state.selecting = false; state.sel.clear(); render(); } }, icon(id), label));
  root.append(h('div', { class: 'shell' },
    h('aside', { class: 'side' }, h('div', { class: 'brand' }, h('img', { src: '/logo.svg', alt: '' }), h('b', {}, 'Enviro')), mk(), h('div', { class: 'grow' }), h('div', { class: 'meter', id: 'meter' })),
    h('main', { class: 'main' }, h('header', { class: 'top', id: 'top' }), h('section', { class: 'content', id: 'content' })),
    h('nav', { class: 'tabbar' }, mk()), h('div', { id: 'uploads' })));
  renderTop(); renderMain(); renderMeter(); renderUploads();
}
function meterEl() {
  const pct = Math.min(100, state.quota ? state.used / state.quota * 100 : 0);
  const bar = h('i'); bar.style.width = pct + '%';
  return h('div', { class: 'meter' }, h('div', {}, 'Storage'), h('div', { class: 'bar' }, bar), h('div', {}, `${fmtSize(state.used)} of ${fmtSize(state.quota)}`));
}
function renderMeter() { const m = document.getElementById('meter'); if (m) m.replaceChildren(...meterEl().childNodes); }
const MAX_ROWS = 5; // upload rows shown at once; the rest collapse into "N more files waiting"
function renderUploads() {
  const box = document.getElementById('uploads'); if (!box) return;
  box.replaceChildren();
  const ups = state.uploads;
  if (!ups.length && !state.job && !state.toast) return;
  const failedCount = ups.filter(u => u.status === 'err' && u.file).length;
  const pending = ups.filter(isPending), doneCount = ups.filter(u => u.status === 'done').length;
  const rank = u => isPending(u) ? 0 : u.status === 'err' ? 1 : 2;   // waiting/active first, then errors, then finished
  const idx = new Map(ups.map((u, i) => [u, i]));
  const pick = [...ups].sort((x, y) => rank(x) - rank(y) || (rank(x) === 2 ? idx.get(y) - idx.get(x) : idx.get(x) - idx.get(y)))
    .slice(0, MAX_ROWS).sort((x, y) => idx.get(x) - idx.get(y));   // finished files only keep a slot while there's room
  const hidden = pending.filter(u => !pick.includes(u)).length;
  const bar = p => { const i = h('i'); i.style.width = Math.round(p * 100) + '%'; return h('div', { class: 'bar' }, i); };
  const rows = [];
  if (state.toast) rows.push(h('div', { class: 'up' }, h('span', { class: 'nm' }, state.toast)));
  if (state.job) rows.push(h('div', { class: 'up' }, h('span', { class: 'nm' }, state.job.text), bar(state.job.pct)));
  if (ups.length) {
    rows.push(h('div', { class: 'hd' }, h('span', {}, `${doneCount} of ${ups.length} uploaded`),
      pending.length ? null : h('span', { class: 'hd-actions' },
        failedCount ? h('button', { class: 'linkbtn', onclick: retryFailed }, `Retry ${failedCount} failed`) : null,
        h('button', { class: 'linkbtn', onclick: () => { state.uploads = []; renderUploads(); } }, 'Dismiss'))));
    pick.forEach(u => rows.push(h('div', { class: 'up' + (u.status === 'err' ? ' err' : '') },
      h('span', { class: 'nm' }, u.status === 'err' ? `${u.name} — ${u.err}` : u.name + (u.status === 'done' ? ' ✓' : '')),
      u.status === 'active' ? bar(u.pct) : null)));
    if (hidden) rows.push(h('div', { class: 'more' }, `${hidden} more file${hidden === 1 ? '' : 's'} waiting for upload`));
  }
  box.append(h('div', { class: 'uploads', role: 'status' }, rows));
}
let toastTimer;
function toast(t, ms = 3500) {
  state.toast = t; renderUploads();
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { state.toast = ''; renderUploads(); }, ms);
}
const LIST_VIEWS = ['files', 'photos', 'bin'];
function renderTop() {
  const t = document.getElementById('top'); if (!t) return;
  const focused = t.contains(document.activeElement) ? document.activeElement.dataset.act : null;
  t.classList.toggle('selecting', state.selecting);
  if (state.selecting) renderSelectBar(t);
  else {
    const titles = { home: 'Home', files: 'Files', photos: 'Photos', bin: 'Bin', about: 'About', settings: 'Settings' };
    const input = h('input', { class: 'search', type: 'search', placeholder: 'Search by name', 'aria-label': 'Search', value: state.q, oninput: e => { state.q = e.target.value; renderMain(); } });
    t.replaceChildren(h('h2', {}, titles[state.view]));
    if (['home', 'files', 'photos'].includes(state.view)) t.append(h('button', { class: 'btn primary', onclick: pickFiles }, icon('up'), 'Upload'));
    if (LIST_VIEWS.includes(state.view)) t.append(h('button', { class: 'btn', 'data-act': 'select', onclick: () => setSelecting(true) }, icon('check'), 'Select'));
    if (LIST_VIEWS.includes(state.view)) t.append(input);
  }
  if (focused) { const el = t.querySelector(`[data-act="${focused}"]`); if (el) el.focus(); }
}
function renderSelectBar(t) {
  const n = state.sel.size, items = visibleItems();
  const all = items.length > 0 && items.every(f => state.sel.has(f.id));
  const ib = (act, ic, label, fn, cls = '', dis = false) => h('button', { class: 'btn ghost icon ' + cls, 'data-act': act, title: label, 'aria-label': label, disabled: dis, onclick: fn }, icon(ic));
  t.replaceChildren(
    ib('cancel', 'x', 'Cancel selection', () => setSelecting(false)),
    h('h2', {}, n ? `${n} selected` : 'Select items'),
    h('span', { class: 'grow' }),
    h('button', { class: 'btn ghost', 'data-act': 'all', onclick: selectAll }, all ? 'Clear' : 'Select all'),
    ...(state.view === 'bin'   // spread: replaceChildren() doesn't accept arrays, they'd turn into text
      ? [ib('restore', 'undo', 'Restore selected', () => bulkAction('restore'), '', n === 0), ib('purge', 'trash', 'Delete selected permanently', () => bulkAction('delete'), 'danger', n === 0)]
      : [ib('dl', 'down', 'Download selected', downloadSelected, '', n === 0 || !!state.job), ib('del', 'trash', 'Move selected to the bin', () => bulkAction('trash'), 'danger', n === 0)]));
}

// ===== Views =====
const match = f => !state.q || f.m.name.toLowerCase().includes(state.q.toLowerCase());
function thumbFor(f) {
  const video = thumbnailType(f).startsWith('video/');
  const box = h('div', { class: 'thumb' }, icon(video ? 'play' : 'doc'));
  if (isImg(f.m.type) || f.has_thumbnail) lazyImage(box, f);
  return box;
}
const visibleThumbnails = new Map();
const unsupportedThumbnails = new Set();
const thumbnailTasks = new Map();
let generatingThumbnail = false;
const io = 'IntersectionObserver' in window ? new IntersectionObserver(entries => {
  for (const { target, isIntersecting } of entries) {
    const f = target.thumbnailFile;
    if (!target.isConnected || !isIntersecting) {
      visibleThumbnails.delete(target);
    } else if (f.has_thumbnail) {
      io.unobserve(target);
      displayThumbnail(target, f);
    } else if (!unsupportedThumbnails.has(f.id)) {
      visibleThumbnails.set(target, f);
    }
  }
  generateVisibleThumbnails();
}) : null;
function resetThumbnailObserver() {
  io?.disconnect();
  visibleThumbnails.clear();
}
function setThumb(box, node) { const keep = [...box.children].filter(c => c.classList.contains('chk')); box.replaceChildren(node, ...keep); }
async function displayThumbnail(box, f) {
  const key = state.master;
  try {
    const u = await thumbnailUrl(f.id);
    if (!box.isConnected || state.master !== key) return;
    const img = h('img', { src: u, alt: '' });
    img.addEventListener('error', () => setThumb(box, icon(thumbnailType(f).startsWith('video/') ? 'play' : 'photos')));
    setThumb(box, img);
  } catch {}
}
function lazyImage(box, f) {
  box.thumbnailFile = f;
  if (io) io.observe(box);
  else if (f.has_thumbnail) displayThumbnail(box, f);
}
function thumbnailAvailable(f) {
  f.has_thumbnail = true;
  const current = (f.deleted_at ? state.bin : state.files).find(item => item.id === f.id);
  if (current) current.has_thumbnail = true;
  for (const box of document.querySelectorAll(`.tile[data-id="${f.id}"], .row[data-id="${f.id}"] .thumb`)) {
    visibleThumbnails.delete(box);
    if (box.thumbnailFile) box.thumbnailFile.has_thumbnail = true;
    if (box.isConnected) displayThumbnail(box, f);
    io?.unobserve(box);
  }
}
function generateStoredThumbnail(f, key) {
  if (f.has_thumbnail) return Promise.resolve(true);
  const active = thumbnailTasks.get(f.id);
  if (active) return active;
  const task = (async () => {
    const type = thumbnailType(f);
    if (!type.startsWith('image/')) return false;
    const media = new Image();
    let temporaryUrl;
    try {
      const cached = f.m.type === type && urlCache.get(f.id);
      const url = cached ? await cached : (temporaryUrl = URL.createObjectURL(new Blob(await fetchFile(f), { type })));
      if (state.master !== key) return false;
      try {
        media.src = url;
        await media.decode();
      } catch {
        if (state.master === key) unsupportedThumbnails.add(f.id);
        throw new Error('The browser couldn’t decode this image (' + type + ')');
      }
      if (!await saveThumbnail(f.id, media, key) || state.master !== key) return false;
      thumbnailAvailable(f);
      return true;
    } finally {
      media.removeAttribute('src');
      if (temporaryUrl) URL.revokeObjectURL(temporaryUrl);
    }
  })().finally(() => {
    if (thumbnailTasks.get(f.id) === task) thumbnailTasks.delete(f.id);
  });
  thumbnailTasks.set(f.id, task);
  return task;
}
async function generateVisibleThumbnails() {
  if (generatingThumbnail || state.thumbnailBatch?.running) return;
  generatingThumbnail = true;
  try {
    for (const [box, f] of visibleThumbnails) {
      if (state.thumbnailBatch?.running) break;
      visibleThumbnails.delete(box);
      const key = state.master;
      if (!key || !box.isConnected || f.has_thumbnail || unsupportedThumbnails.has(f.id)) continue;
      try {
        await generateStoredThumbnail(f, key);
      } catch {} // Leave the placeholder so unsupported or unavailable photos remain selectable.
    }
  } finally {
    generatingThumbnail = false;
  }
}
function emptyState(text, withUpload) {
  return h('div', { class: 'empty' }, h('p', {}, text), withUpload ? h('button', { class: 'btn primary', onclick: pickFiles }, icon('up'), 'Upload files') : null);
}
async function trash(f) { try { await api(`/api/files/${f.id}/trash`, { method: 'POST' }); await refresh(); } catch (e) { toast(e.message); } }
async function restore(f) { try { await api(`/api/files/${f.id}/restore`, { method: 'POST' }); await refresh(); } catch (e) { toast(e.message); } }
async function purgeOne(f) { if (!confirm(`Permanently delete "${f.m.name}"? This can’t be undone.`)) return; try { await api('/api/files/' + f.id, { method: 'DELETE' }); await refresh(); } catch (e) { toast(e.message); } }
const act = (ic, label, fn, cls = '') => h('button', { class: 'btn ghost icon ' + cls, title: label, 'aria-label': label, onclick: fn }, icon(ic));

const chk = () => h('span', { class: 'chk', 'aria-hidden': 'true' }, icon('check'));
const pressGuard = () => Date.now() - state.pressedAt > 700;   // ignore the click that follows a long-press
function fileRow(f, inBin) {
  const row = h('div', { class: 'row' + (state.sel.has(f.id) ? ' picked' : ''), 'data-id': f.id },
    chk(), thumbFor(f),
    h('button', { class: 'name', title: f.m.name, onclick: () => { if (!state.selecting && !inBin) preview(f); } }, f.m.name),
    h('span', { class: 'dim sz' }, fmtSize(f.m.size)),
    h('span', { class: 'dim d' }, inBin ? `${Math.max(0, Math.ceil(state.binDays - (Date.now() - f.deleted_at) / 864e5))} days left` : fmtDate(f.created)),
    h('span', { class: 'acts' }, inBin
      ? [act('undo', 'Restore', () => restore(f)), act('x', 'Delete permanently', () => purgeOne(f), 'danger')]
      : [act('down', 'Download', () => download(f)), act('trash', 'Move to bin', () => trash(f), 'danger')]));
  row.addEventListener('click', () => { if (state.selecting && pressGuard()) toggleSel(f); });
  longPress(row, f);
  return row;
}
function tile(f) {
  const t = h('button', { class: 'tile' + (state.sel.has(f.id) ? ' picked' : ''), 'data-id': f.id, title: f.m.name, 'aria-label': f.m.name,
    onclick: () => { if (!state.selecting) preview(f); else if (pressGuard()) toggleSel(f); } }, icon('photos'), chk());
  lazyImage(t, f);
  longPress(t, f);
  return t;
}

// ---- Home: recently opened + recently uploaded ----
function homeView(c) {
  if (!state.files.length) return c.append(emptyState('No files yet. Drop files anywhere on this page or upload them.', true));
  const recentUp = state.files.slice(0, 5);   // the server returns newest first
  const recentOpen = state.files.filter(f => f.accessed).sort((x, y) => y.accessed - x.accessed).slice(0, 5);
  const section = (title, list, empty) => h('section', { class: 'sect' }, h('h3', {}, title),
    list.length ? h('div', { class: 'rows' }, list.map(f => fileRow(f))) : h('p', { class: 'dim' }, empty));
  c.append(h('div', { class: 'home-meter' }, meterEl()),
    section('Recently opened', recentOpen, 'Files you open or download will show up here.'),
    section('Recently uploaded', recentUp, 'No uploads yet.'));
}

function renderMain() {
  const c = document.getElementById('content'); if (!c) return;
  resetThumbnailObserver();
  document.querySelectorAll('.nav').forEach(n => n.classList.toggle('on', n.dataset.v === state.view));
  c.replaceChildren();
  const sel = state.selecting ? ' sel' : '';
  if (state.view === 'home') homeView(c);
  else if (state.view === 'files') {
    const l = state.files.filter(match);
    c.append(l.length ? h('div', { class: 'rows' + sel }, l.map(f => fileRow(f))) : emptyState(state.q ? 'No files match your search.' : 'No files yet. Drop files anywhere on this page or upload them.', !state.q));
  } else if (state.view === 'photos') {
    const l = state.files.filter(f => isImg(f.m.type) && match(f));
    c.append(l.length ? h('div', { class: 'grid' + sel }, l.map(tile)) : emptyState('No photos yet. Upload images and they appear here.', !state.q));
  } else if (state.view === 'bin') {
    const l = state.bin.filter(match);
    c.append(h('div', { class: 'banner' }, h('span', {}, `Deleted files stay here for ${state.binDays} days, then are removed for good.`), state.bin.length ? h('button', { class: 'btn danger', onclick: async () => { if (confirm('Permanently delete everything in the bin?')) { await api('/api/bin', { method: 'DELETE' }); refresh(); } } }, 'Empty bin') : null));
    c.append(l.length ? h('div', { class: 'rows' + sel }, l.map(f => fileRow(f, true))) : emptyState('The bin is empty.'));
  } else if (state.view === 'about') aboutView(c);
  else settingsView(c);
  if (state.selecting) syncSel();
}

// ---- Selecting several files ----
const visibleItems = () => state.view === 'files' ? state.files.filter(match) : state.view === 'photos' ? state.files.filter(f => isImg(f.m.type) && match(f)) : state.view === 'bin' ? state.bin.filter(match) : [];
function syncSel() {
  document.querySelectorAll('#content [data-id]').forEach(el => {
    const on = state.sel.has(el.dataset.id);
    el.classList.toggle('picked', on);
    const btn = el.classList.contains('tile') ? el : el.querySelector('.name');
    if (btn) { if (state.selecting) btn.setAttribute('aria-pressed', String(on)); else btn.removeAttribute('aria-pressed'); }
  });
}
function updateSelUI() { renderTop(); syncSel(); }
function setSelecting(on) {
  state.selecting = on; if (!on) state.sel.clear();
  document.querySelectorAll('#content .rows, #content .grid').forEach(el => el.classList.toggle('sel', on));
  updateSelUI();
}
function toggleSel(f) { state.sel.has(f.id) ? state.sel.delete(f.id) : state.sel.add(f.id); updateSelUI(); }
function selectAll() {
  const items = visibleItems(), all = items.length > 0 && items.every(f => state.sel.has(f.id));
  items.forEach(f => all ? state.sel.delete(f.id) : state.sel.add(f.id)); updateSelUI();
}
function longPress(el, f) {   // touch: hold a file to start selecting
  let timer, x0 = 0, y0 = 0;
  const stop = () => clearTimeout(timer);
  el.addEventListener('pointerdown', e => {
    if (e.pointerType !== 'touch' || state.selecting || !LIST_VIEWS.includes(state.view)) return;
    x0 = e.clientX; y0 = e.clientY;
    timer = setTimeout(() => { state.pressedAt = Date.now(); setSelecting(true); state.sel.add(f.id); updateSelUI(); if (navigator.vibrate) navigator.vibrate(10); }, 450);
  });
  el.addEventListener('pointermove', e => { if (Math.hypot(e.clientX - x0, e.clientY - y0) > 10) stop(); });
  ['pointerup', 'pointercancel', 'pointerleave'].forEach(ev => el.addEventListener(ev, stop));
}
async function bulkAction(action) {
  const ids = [...state.sel]; if (!ids.length) return;
  const n = ids.length, s = n === 1 ? '' : 's';
  if (action === 'delete' && !confirm(`Permanently delete ${n} file${s}? This can’t be undone.`)) return;
  try {
    for (let i = 0; i < n; i += 200) await api('/api/files/bulk', { method: 'POST', json: { action, ids: ids.slice(i, i + 200) } });
    setSelecting(false);
    toast(action === 'trash' ? `${n} file${s} moved to the bin` : action === 'restore' ? `${n} file${s} restored` : `${n} file${s} deleted`);
    await refresh();
  } catch (e) { toast(e.message); }
}

// ===== ZIP BEGIN =====
// Several files are decrypted in the browser, compressed (deflate) and handed over as ONE zip,
// and only after every file has been read successfully. If any file fails, nothing is downloaded.
const ZIP_LIMIT = 1024 * 1024 * 1024; // the zip is built in memory, so keep it modest
const CRC_T = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc32 = parts => { let c = 0xFFFFFFFF; for (const p of parts) for (let i = 0; i < p.length; i++) c = CRC_T[(c ^ p[i]) & 255] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; };
function dosTime(ms) {
  const d = new Date(ms || Date.now()), y = Math.max(1980, d.getFullYear());
  return [(d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1), ((y - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate()];
}
function zipNames(items) {   // safe, unique names inside the zip
  const used = new Set();
  return items.map(f => {
    const n = (f.m.name.replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').replace(/^\.+/, '_')) || 'file';
    let cand = n, i = 1;
    while (used.has(cand.toLowerCase())) { i++; const dot = n.lastIndexOf('.'); cand = dot > 0 ? `${n.slice(0, dot)} (${i})${n.slice(dot)}` : `${n} (${i})`; }
    used.add(cand.toLowerCase()); return cand;
  });
}
async function deflate(blob) {
  const s = blob.stream().pipeThrough(new CompressionStream('deflate-raw'));
  return new Blob([await new Response(s).arrayBuffer()]);
}
async function buildZip(items, onFile) {
  const names = zipNames(items), out = [], central = []; let offset = 0;
  for (let i = 0; i < items.length; i++) {
    const f = items[i]; onFile(i + 1, items.length, 0);
    let parts;
    try { parts = await fetchFile(f, p => onFile(i + 1, items.length, p)); }
    catch (e) { throw new Error(`couldn’t read “${f.m.name}” (${e.message}). Nothing was downloaded.`); }
    const usize = parts.reduce((s, p) => s + p.length, 0), crc = crc32(parts);
    let method = 0, data = new Blob(parts);
    if (typeof CompressionStream === 'function' && usize > 64) {
      try { const z = await deflate(data); if (z.size < usize) { method = 8; data = z; } } catch {}   // otherwise stored as-is
    }
    const nameBytes = enc.encode(names[i]), [tm, dt] = dosTime(f.m.mtime);
    const lh = new DataView(new ArrayBuffer(30));
    lh.setUint32(0, 0x04034b50, true); lh.setUint16(4, 20, true); lh.setUint16(6, 0x0800, true); lh.setUint16(8, method, true);
    lh.setUint16(10, tm, true); lh.setUint16(12, dt, true); lh.setUint32(14, crc, true); lh.setUint32(18, data.size, true);
    lh.setUint32(22, usize, true); lh.setUint16(26, nameBytes.length, true); lh.setUint16(28, 0, true);
    out.push(lh.buffer, nameBytes, data);
    const ch = new DataView(new ArrayBuffer(46));
    ch.setUint32(0, 0x02014b50, true); ch.setUint16(4, 20, true); ch.setUint16(6, 20, true); ch.setUint16(8, 0x0800, true);
    ch.setUint16(10, method, true); ch.setUint16(12, tm, true); ch.setUint16(14, dt, true); ch.setUint32(16, crc, true);
    ch.setUint32(20, data.size, true); ch.setUint32(24, usize, true); ch.setUint16(28, nameBytes.length, true); ch.setUint32(42, offset, true);
    central.push(ch.buffer, nameBytes);
    offset += 30 + nameBytes.length + data.size;
  }
  const cdSize = central.reduce((s, x) => s + x.byteLength, 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true); end.setUint16(8, items.length, true); end.setUint16(10, items.length, true);
  end.setUint32(12, cdSize, true); end.setUint32(16, offset, true);
  return new Blob([...out, ...central, end.buffer], { type: 'application/zip' });
}
// ===== ZIP END =====

function saveBlob(blob, name) {
  const url = URL.createObjectURL(blob), a = h('a', { href: url, download: name });
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 120000);
}
async function downloadSelected() {
  const items = state.files.filter(f => state.sel.has(f.id));
  if (!items.length || state.job) return;
  if (items.length === 1) return download(items[0]);
  const total = items.reduce((s, f) => s + f.m.size, 0);
  if (total > ZIP_LIMIT) { toast(`That’s ${fmtSize(total)}. Zip downloads are limited to ${fmtSize(ZIP_LIMIT)}, so select fewer files.`, 8000); return; }
  state.job = { text: 'Preparing zip…', pct: 0 }; renderUploads(); renderTop();
  try {
    const blob = await buildZip(items, (i, n, frac) => { state.job.text = `Preparing zip: file ${i} of ${n}`; state.job.pct = (i - 1 + frac) / n; renderUploads(); });
    saveBlob(blob, `enviro-files-${new Date().toISOString().slice(0, 10)}.zip`);
    toast(`Downloaded ${items.length} files as one zip`);
  } catch (e) { toast('Zip not created: ' + e.message, 9000); }
  state.job = null; renderUploads(); if (state.selecting) renderTop();
}

// ===== Preview =====
async function preview(f) {
  const t = f.m.type, key = state.master;
  markAccessed(f);
  if (!(isImg(t) || isVid(t) || isAud(t))) return download(f);
  const veil = h('div', { class: 'veil', role: 'dialog', 'aria-label': f.m.name }, h('button', { class: 'btn icon x', 'aria-label': 'Close', onclick: () => veil.remove() }, icon('x')), h('p', { class: 'cap' }, 'Loading original…'));
  veil.addEventListener('click', e => { if (e.target === veil) veil.remove(); });
  document.body.append(veil);
  try {
    const u = await blobUrl(f);
    const media = isImg(t) ? h('img', { src: u, alt: f.m.name }) : h(isVid(t) ? 'video' : 'audio', { src: u, controls: true, autoplay: true });
    if (isImg(t) && !f.has_thumbnail) media.addEventListener('load', async () => {
      try {
        if (!await saveThumbnail(f.id, media, key) || state.master !== key) return;
        thumbnailAvailable(f);
      } catch {} // A failed thumbnail never interrupts opening the original.
    }, { once: true });
    const cap = h('p', { class: 'cap' }, f.m.name);
    media.addEventListener('error', () => {
      media.replaceWith(h('div', { class: 'cap' }, 'This browser can’t display this file.', h('br'), h('button', { class: 'btn primary', onclick: () => download(f) }, icon('down'), 'Download instead')));
    });
    veil.querySelector('.cap').replaceWith(h('div', {}, media, cap));
  } catch (e) { veil.querySelector('.cap').textContent = 'Couldn’t open this file: ' + e.message; }
}

// ===== About =====
async function aboutView(c) {
  c.append(h('div', { class: 'empty' }, 'Loading…'));
  try {
    const a = await getJSON('/api/about');
    const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
    const logins = a.logins || [];
    c.replaceChildren(
      h('div', { class: 'card' }, h('h3', {}, 'About Enviro'),
        h('div', { class: 'kv' }, h('span', {}, 'Version'), h('b', {}, a.version))),
      h('div', { class: 'card' }, h('h3', {}, 'Recent logins'),
        logins.length ? logins.map(login => {
          const date = new Date(login.logged_at);
          return h('div', { class: 'kv login-entry' },
            h('div', {}, h('b', {}, login.device), h('br'), h('span', { class: 'dim' }, 'IP ' + login.ip)),
            h('time', { class: 'dim', datetime: date.toISOString() }, dateTime.format(date)));
        }) : h('p', {}, 'New sign-ins will appear here.')));
  } catch (e) { c.replaceChildren(h('div', { class: 'empty' }, 'Couldn’t load server info: ' + e.message)); }
}

// ===== Settings =====
async function loadAllThumbnails() {
  const key = state.master;
  if (!key || state.thumbnailBatch?.running) return;
  const batch = state.thumbnailBatch = { running: true, total: null, ready: 0, failed: 0, lastFailure: '', error: '' };
  renderThumbnailBatch();
  try {
    await Promise.allSettled(thumbnailTasks.values());
    if (state.master !== key) return;
    const { files } = await getJSON('/api/files');
    if (state.master !== key) return;
    const images = (await Promise.all(files.map(readMeta))).filter(file => thumbnailType(file).startsWith('image/'));
    batch.total = images.length;
    batch.ready = images.filter(file => file.has_thumbnail).length;
    renderThumbnailBatch();
    for (const file of images) {
      if (state.master !== key) return;
      if (file.has_thumbnail) continue;
      try {
        if (!await generateStoredThumbnail(file, key)) throw new Error('No usable image frame');
        batch.ready++;
      } catch (error) {
        batch.failed++;
        batch.lastFailure = file.m.name + ' — ' + (error.message || 'Thumbnail generation failed');
      }
      if (state.master !== key) return;
      renderThumbnailBatch();
    }
  } catch (e) {
    batch.error = e.message;
  } finally {
    batch.running = false;
    if (state.thumbnailBatch === batch) {
      renderThumbnailBatch();
      generateVisibleThumbnails();
    }
  }
}
function renderThumbnailBatch() {
  const card = document.getElementById('thumbnail-batch');
  if (!card) return;
  const batch = state.thumbnailBatch;
  const checked = batch ? batch.ready + batch.failed : 0;
  let message = '';
  if (batch?.error) message = 'Couldn’t scan files. ' + batch.error;
  else if (batch?.total === null) message = 'Scanning for images…';
  else if (batch?.total === 0) message = 'No images found.';
  else if (batch) {
    message = `${batch.ready} of ${batch.total} thumbnails ready · ${batch.total - checked} remaining`;
    if (batch.failed) message += ` · ${batch.failed} couldn’t be generated`;
  }
  card.replaceChildren(h('div', {},
    h('h3', {}, 'Thumbnails'),
    h('p', {}, 'Generate missing thumbnails for images in your files.'),
    batch?.total ? h('progress', { class: 'thumbnail-progress', max: batch.total, value: checked, 'aria-label': 'Thumbnails checked' }) : null,
    message ? h('p', { role: 'status' }, message) : null,
    batch?.lastFailure ? h('p', {}, 'Latest failure: ' + batch.lastFailure) : null,
    h('button', { class: 'btn', type: 'button', disabled: batch?.running, onclick: loadAllThumbnails }, 'Load all thumbnails')));
}
function settingsView(c) {
  const theme = localStorage.getItem('enviro-theme') || 'light';
  const setTheme = v => { localStorage.setItem('enviro-theme', v); document.documentElement.dataset.theme = v; renderMain(); };
  const seg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Theme' }, ['light', 'dark'].map(v => h('button', { class: theme === v ? 'on' : '', onclick: () => setTheme(v) }, v === 'light' ? 'Light' : 'Dark')));

  const err = h('p', { class: 'msg', role: 'alert' });
  const cur = field('Current password', { type: 'password', autocomplete: 'current-password', required: true });
  const n1 = field('New password (12+ characters)', { type: 'password', autocomplete: 'new-password', minlength: 12, required: true });
  const n2 = field('Repeat new password', { type: 'password', autocomplete: 'new-password', minlength: 12, required: true });
  const btn = h('button', { class: 'btn primary', type: 'submit' }, 'Change password');
  const form = h('form', {}, cur, n1, n2, err, btn);
  form.addEventListener('submit', async e => {
    e.preventDefault(); err.className = 'msg';
    const v = x => x.querySelector('input').value;
    if (v(n1) !== v(n2)) { err.textContent = 'New passwords don’t match.'; return; }
    btn.disabled = true; err.className = 'msg info'; err.textContent = 'Re-encrypting your key…';
    try {
      const old = await derive(v(cur), state.me.salt), raw = await open(old.kek, unb64(state.me.wrapped), 'enviro-vault');
      const salt = b64(rand(16)), nu = await derive(v(n1), salt), wrapped = b64(await seal(nu.kek, raw, 'enviro-vault'));
      await api('/api/password', { method: 'POST', json: { oldSecret: old.secret, newSecret: nu.secret, newSalt: salt, wrapped } });
      state.me.salt = salt; state.me.wrapped = wrapped; form.reset(); err.textContent = 'Password changed. Your files didn’t need re-encrypting.';
    } catch (ex) { err.className = 'msg'; err.textContent = ex.name === 'OperationError' ? 'Current password is incorrect.' : ex.message; }
    btn.disabled = false;
  });
  c.append(
    h('div', { class: 'card' }, h('h3', {}, 'Appearance'), h('p', {}, 'Choose how Enviro looks on this device.'), seg),
    h('div', { class: 'card', id: 'thumbnail-batch' }),
    h('div', { class: 'card' }, h('h3', {}, 'Password'), h('p', {}, 'Your password protects your encryption key. Lose it and your files can’t be recovered.'), form),
    h('div', { class: 'card' }, h('h3', {}, 'Account'),
      h('div', { class: 'kv' }, h('span', {}, 'Username'), h('b', {}, state.me.user)),
      h('div', { class: 'kv' }, h('span', {}, 'Storage used'), h('b', {}, `${fmtSize(state.used)} of ${fmtSize(state.quota)}`)),
            h('div', { style: null }, h('button', { class: 'btn', onclick: () => lock(false), type: 'button' }, 'Lock now'), ' ', h('button', { class: 'btn danger', onclick: signOut, type: 'button' }, 'Sign out'))));
  renderThumbnailBatch();
}

// ===== File picker: one permanent input (a re-created or detached input can lose the selection on iOS) =====
const picker = h('input', { type: 'file', multiple: true, id: 'picker', class: 'sr', tabindex: '-1', 'aria-hidden': 'true', onchange: onPicked });
document.body.append(picker);
function pickFiles() { picker.value = ''; picker.click(); }   // reset first, so choosing the same photos again still fires 'change'
function onPicked() {
  const all = [...picker.files]; if (!all.length) return;
  const files = all.slice(0, PICK_LIMIT);
  if (all.length > files.length) toast(`You chose ${all.length} files. iPhones and iPads work best with ${PICK_LIMIT} at a time, so the first ${PICK_LIMIT} were added. Choose the rest in another batch.`, 12000);
  enqueue(files);
}

// ===== Drag & drop + boot =====
addEventListener('keydown', e => { if (e.key === 'Escape' && state.selecting && !document.querySelector('.veil')) setSelecting(false); });
addEventListener('beforeunload', e => { if (state.uploads.some(isPending)) { e.preventDefault(); e.returnValue = ''; } });
addEventListener('dragover', e => { if (state.master) { e.preventDefault(); document.body.classList.add('drop'); } });
addEventListener('dragleave', e => { if (!e.relatedTarget) document.body.classList.remove('drop'); });
addEventListener('drop', e => { e.preventDefault(); document.body.classList.remove('drop'); if (state.master && e.dataTransfer.files.length) { state.view = 'files'; renderTop(); renderMain(); enqueue([...e.dataTransfer.files]); } });

// ===== Maintenance banner (set by the server owner with: node cli.js maint-banner "text") =====
let bannerText = '';
function setBanner(t) {
  t = typeof t === 'string' ? t : '';
  if (t === bannerText) return; bannerText = t;
  let el = document.getElementById('maint');
  if (!t) { if (el) el.remove(); return; }
  if (!el) { el = h('div', { id: 'maint', class: 'maint', role: 'status' }); document.body.prepend(el); }
  el.textContent = t; // text only, never HTML
}
async function pollBanner() { try { setBanner((await (await fetch('/api/banner', { cache: 'no-store' })).json()).text); } catch {} }
setInterval(pollBanner, 60000);

(async function boot() {
  pollBanner();
  try { state.me = await getJSON('/api/me'); } catch { state.me = null; }
  render();
  if (state.master) refresh();
})();
// refresh file list whenever the vault becomes unlocked
const origRender = render;
render = function () { origRender(); if (state.me && state.master && !state._loaded) { state._loaded = true; refresh(); } if (!state.master) state._loaded = false; };
})();
