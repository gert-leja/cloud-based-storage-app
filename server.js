'use strict';
const fs = require('fs'), fsp = fs.promises, path = require('path'), crypto = require('crypto');
const http = require('http'), https = require('https');
const { isIP } = require('net');
const express = require('express');
const cfg = require('./lib/config'), db = require('./lib/db'), users = require('./lib/users');
const { runBackup } = require('./lib/backup');

if (!cfg.DEV && !cfg.PUBLIC_URL.startsWith('https://')) { console.error('PUBLIC_URL must be an https:// address (or set DEV_INSECURE=1 for local testing).'); process.exit(1); }
users.list(); // fail fast if ENVIRO_SECRET is wrong

const app = express();
app.disable('x-powered-by');
if (cfg.TRUST_PROXY) app.set('trust proxy', 1);

// ---- Enforce HTTPS + security headers ----
app.use((req, res, next) => {
  if (cfg.DEV || req.secure) return next();
  if (req.method === 'GET' || req.method === 'HEAD') return res.redirect(308, cfg.PUBLIC_URL + req.originalUrl);
  res.status(400).send('HTTPS required');
});
app.use((req, res, next) => {
  res.set({
    'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; style-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()', 'Cross-Origin-Opener-Policy': 'same-origin',
  });
  next();
});

// ---- Sessions: random id in an HttpOnly/Secure/SameSite=Strict cookie, only its hash is stored ----
const COOKIE = cfg.DEV ? 'sid' : '__Host-sid';
const SEC = cfg.DEV ? '' : '; Secure';
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const cookies = req => Object.fromEntries((req.headers.cookie || '').split(';').map(c => c.trim().split(/=(.*)/s).slice(0, 2)).filter(p => p[0]));
const recentLogins = db.prepare('SELECT logged_at, ip, device FROM login_history WHERE user=? ORDER BY id DESC LIMIT 3');
const recordSession = db.transaction((sidHash, user, method, now, ip, device) => {
  db.prepare('INSERT INTO sessions VALUES(?,?,?,?)').run(sidHash, user, method, now + 7 * 864e5);
  db.prepare('INSERT INTO login_history(user, logged_at, ip, device) VALUES(?,?,?,?)').run(user, now, ip, device);
  db.prepare('DELETE FROM login_history WHERE user=? AND id IN (SELECT id FROM login_history WHERE user=? ORDER BY id DESC LIMIT -1 OFFSET 3)').run(user, user);
});
function deviceLabel(agent) {
  if (/iPad/i.test(agent)) return 'iPad';
  if (/iPhone/i.test(agent)) return 'iPhone';
  if (/iPod/i.test(agent)) return 'iPod';
  if (/Android/i.test(agent)) return 'Android device';
  if (/CrOS/i.test(agent)) return 'Chromebook';
  if (/Windows/i.test(agent)) return 'Windows PC';
  if (/Macintosh|Mac OS X/i.test(agent)) return 'Mac';
  if (/Linux/i.test(agent)) return 'Linux device';
  return 'Unknown device';
}
function startSession(req, res, user, method) {
  const sid = crypto.randomBytes(32).toString('base64url');
  const address = (req.ip || '').replace(/^::ffff:(?=\d+\.)/i, '');
  recordSession(sha(sid), user, method, Date.now(), isIP(address) ? address : 'Unknown', deviceLabel(req.get('user-agent') || ''));
  res.append('Set-Cookie', `${COOKIE}=${sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age=604800${SEC}`);
}
function auth(req, res, next) {
  const sid = cookies(req)[COOKIE];
  const row = sid && db.prepare('SELECT * FROM sessions WHERE id=? AND expires>?').get(sha(sid), Date.now());
  const user = row && users.get(row.user);
  if (!user) return res.status(401).json({ error: 'Sign in required' });
  req.user = user; req.method_ = row.method; req.sidHash = row.id;
  next();
}
// CSRF: SameSite=Strict + a custom header that cross-site pages cannot send
app.use('/api', (req, res, next) =>
  (req.method === 'GET' || req.get('X-Enviro') === '1') ? next() : res.status(403).json({ error: 'Bad request' }));
app.use('/api', express.json({ limit: '64kb' }));

// ---- Login rate limit ----
const fails = new Map();
const limited = k => { const f = fails.get(k); return f && f.n >= 5 && Date.now() < f.until; };
const noteFail = k => { const f = fails.get(k) || { n: 0 }; f.n++; f.until = Date.now() + 15 * 60e3; fails.set(k, f); };

// ---- Helpers ----
const str = (v, max) => typeof v === 'string' && v.length > 0 && v.length <= max;
const B64 = /^[A-Za-z0-9+/=_-]+$/;
const ID = /^[a-f0-9]{32}$/;
const used = u => db.prepare('SELECT COALESCE(SUM(size + COALESCE(length(thumbnail),0)),0) s FROM files WHERE user=?').get(u).s;
const blobDir = (u, id) => path.join(cfg.DATA, 'blobs', u, id);
const me = u => ({ user: u.name, salt: u.salt, wrapped: u.wrapped, quota: u.quotaBytes, used: used(u.name) });

// ---- Auth routes ----
app.get('/api/banner', (req, res) => {   // public on purpose: shown on the sign-in page too
  const r = db.prepare("SELECT value FROM settings WHERE key='maint_banner'").get();
  res.set('Cache-Control', 'no-store').json({ text: r ? r.value : '' });
});
app.get('/api/salt', (req, res) => {
  const n = String(req.query.u || '').toLowerCase();
  const u = users.NAME.test(n) && users.get(n);
  res.json({ salt: u ? u.salt : users.fakeSalt(n) });
});
app.post('/api/login', (req, res) => {
  const n = String(req.body.u || '').toLowerCase(), secret = req.body.secret;
  if (!str(secret, 200)) return res.status(400).json({ error: 'Bad request' });
  const key = req.ip + '|' + n;
  if (limited(key)) return res.status(429).json({ error: 'Too many attempts. Try again in 15 minutes.' });
  const u = users.NAME.test(n) ? users.get(n) : null;
  if (!users.verify(u, secret)) { noteFail(key); return res.status(401).json({ error: 'Incorrect username or password' }); }
  fails.delete(key); startSession(req, res, n, 'password'); res.json(me(u));
});
app.post('/api/logout', auth, (req, res) => {
  db.prepare('DELETE FROM sessions WHERE id=?').run(req.sidHash);
  res.append('Set-Cookie', `${COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${SEC}`); res.json({ ok: true });
});
app.get('/api/me', auth, (req, res) => res.json(me(req.user)));
app.get('/api/about', auth, (req, res) => {
  let total = 0, free = 0;
  try { const st = fs.statfsSync(cfg.DATA); total = st.blocks * st.bsize; free = st.bavail * st.bsize; } catch {}
  const stored = db.prepare('SELECT COALESCE(SUM(size + COALESCE(length(thumbnail),0)),0) s FROM files').get().s; // all users combined, no per-user detail
  res.set('Cache-Control', 'private, no-store').json({ version: require('./package.json').version, disk: { total, free }, stored,
    quota: req.user.quotaBytes, used: used(req.user.name), binDays: cfg.BIN_DAYS, logins: recentLogins.all(req.user.name) });
});

// First-time setup: user chooses their own password; the browser sends only a derived login secret + wrapped vault key.
app.put('/api/vault', auth, (req, res) => {
  const { salt, secret, wrapped } = req.body;
  if (req.user.wrapped) return res.status(409).json({ error: 'Already set up' });
  if (![salt, secret, wrapped].every(v => str(v, 400) && B64.test(v))) return res.status(400).json({ error: 'Bad request' });
  users.setAuth(req.user.name, salt, secret); users.update(req.user.name, { wrapped });
  res.json({ ok: true });
});
app.post('/api/password', auth, (req, res) => {
  const { oldSecret, newSecret, newSalt, wrapped } = req.body;
  if (![oldSecret, newSecret, newSalt, wrapped].every(v => str(v, 400) && B64.test(v))) return res.status(400).json({ error: 'Bad request' });
  if (!users.verify(req.user, oldSecret)) return res.status(401).json({ error: 'Current password is incorrect' });
  users.setAuth(req.user.name, newSalt, newSecret); users.update(req.user.name, { wrapped });
  res.json({ ok: true });
});

// ---- Files (the server only ever sees ciphertext) ----
const owned = (req, status) => {
  if (!ID.test(req.params.id)) return null;
  const f = db.prepare('SELECT id,size,chunks,status,thumbnail IS NOT NULL AS has_thumbnail FROM files WHERE id=? AND user=?').get(req.params.id, req.user.name);
  return f && (!status || f.status === status) ? f : null;
};
app.get('/api/files', auth, (req, res) => {
  const bin = req.query.bin === '1';
  const rows = db.prepare(`SELECT id,meta,size,chunks,created,deleted_at,accessed,thumbnail IS NOT NULL AS has_thumbnail FROM files WHERE user=? AND status='ready' AND deleted_at IS ${bin ? 'NOT NULL' : 'NULL'} ORDER BY created DESC`).all(req.user.name);
  res.json({ files: rows, used: used(req.user.name), quota: req.user.quotaBytes, binDays: cfg.BIN_DAYS });
});
app.post('/api/files', auth, (req, res) => {
  const { id, size, chunks, meta } = req.body;
  const per = cfg.CHUNK + cfg.OVERHEAD;
  if (!ID.test(id) || !str(meta, 8192) || !B64.test(meta) || !Number.isInteger(size) || !Number.isInteger(chunks) ||
      chunks < 1 || chunks > 20000 || size < chunks * cfg.OVERHEAD || size > chunks * per || size <= (chunks - 1) * per)
    return res.status(400).json({ error: 'Invalid upload' });
  const prior = db.prepare('SELECT user,size,chunks,status FROM files WHERE id=?').get(id);
  if (prior) return (prior.user === req.user.name && prior.size === size && prior.chunks === chunks && prior.status === 'uploading')
    ? res.json({ ok: true }) : res.status(409).json({ error: 'Duplicate upload id' });
  if (used(req.user.name) + size > req.user.quotaBytes) return res.status(413).json({ error: 'Not enough storage space' });
  try { db.prepare('INSERT INTO files(id,user,meta,size,chunks,created,touched) VALUES(?,?,?,?,?,?,?)').run(id, req.user.name, meta, size, chunks, Date.now(), Date.now()); }
  catch { return res.status(409).json({ error: 'Duplicate upload id' }); }
  res.json({ ok: true });
});
// "last activity" on an upload: lets the server owner see who is uploading right now (cli.js active-uploads)
const touch = (req, res, next) => { if (ID.test(req.params.id)) db.prepare('UPDATE files SET touched=? WHERE id=? AND user=?').run(Date.now(), req.params.id, req.user.name); next(); };
app.put('/api/files/:id/chunks/:n', auth, touch, express.raw({ type: 'application/octet-stream', limit: '5mb' }), async (req, res) => {
  const f = owned(req, 'uploading'), n = Number(req.params.n);
  if (!f || !Number.isInteger(n) || n < 0 || n >= f.chunks || !Buffer.isBuffer(req.body)) return res.status(400).json({ error: 'Invalid chunk' });
  const per = cfg.CHUNK + cfg.OVERHEAD;
  if (req.body.length !== (n < f.chunks - 1 ? per : f.size - (f.chunks - 1) * per)) return res.status(400).json({ error: 'Wrong chunk size' });
  const dir = blobDir(req.user.name, f.id);
  await fsp.mkdir(dir, { recursive: true, mode: 0o700 });
  const dest = path.join(dir, String(n)), tmp = dest + '.tmp';
  const fh = await fsp.open(tmp, 'w', 0o600);
  try { await fh.writeFile(req.body); await fh.sync(); } finally { await fh.close(); }
  await fsp.rename(tmp, dest);   // a chunk is either fully there or not there at all
  db.prepare('UPDATE files SET touched=? WHERE id=?').run(Date.now(), f.id);
  res.json({ ok: true });
});
app.post('/api/files/:id/complete', auth, async (req, res) => {
  const f = owned(req);
  if (!f) return res.status(404).json({ error: 'Not found' });
  if (f.status === 'ready') return res.json({ ok: true, used: used(req.user.name) });   // retry after a lost response
  const dir = blobDir(req.user.name, f.id), per = cfg.CHUNK + cfg.OVERHEAD;
  for (let i = 0; i < f.chunks; i++) {
    const want = i < f.chunks - 1 ? per : f.size - (f.chunks - 1) * per;
    const st = await fsp.stat(path.join(dir, String(i))).catch(() => null);
    if (!st || st.size !== want) return res.status(400).json({ error: `Chunk ${i} is missing or incomplete` });
  }
  db.prepare("UPDATE files SET status='ready', touched=? WHERE id=?").run(Date.now(), f.id);
  res.json({ ok: true, used: used(req.user.name) });
});
app.get('/api/files/:id/chunks/:n', auth, (req, res) => {
  const f = owned(req, 'ready'), n = Number(req.params.n);
  if (!f || !Number.isInteger(n) || n < 0 || n >= f.chunks) return res.status(404).json({ error: 'Not found' });
  const file = path.join(blobDir(req.user.name, f.id), String(n));
  let st; try { st = fs.statSync(file); } catch { return res.status(404).json({ error: 'Not found' }); }
  res.set({ 'Content-Type': 'application/octet-stream', 'Content-Length': st.size, 'Cache-Control': 'private, no-store' });
  fs.createReadStream(file).on('error', () => res.destroy()).pipe(res);
});
const MAX_THUMBNAIL = 64 * 1024 + cfg.OVERHEAD;
app.put('/api/files/:id/thumbnail', auth, express.raw({ type: 'application/octet-stream', limit: MAX_THUMBNAIL }), (req, res) => {
  const f = owned(req, 'ready');
  if (!f) return res.status(404).json({ error: 'Not found' });
  if (!Buffer.isBuffer(req.body) || req.body.length <= cfg.OVERHEAD || req.body.length > MAX_THUMBNAIL)
    return res.status(400).json({ error: 'Invalid thumbnail' });
  if (f.has_thumbnail) return res.json({ ok: true });
  if (used(req.user.name) + req.body.length > req.user.quotaBytes)
    return res.status(413).json({ error: 'Not enough storage space' });
  db.prepare('UPDATE files SET thumbnail=? WHERE id=? AND user=?').run(req.body, f.id, req.user.name);
  res.json({ ok: true });
});
app.get('/api/files/:id/thumbnail', auth, (req, res) => {
  const f = owned(req, 'ready');
  if (!f?.has_thumbnail) return res.status(404).json({ error: 'Not found' });
  const { thumbnail } = db.prepare('SELECT thumbnail FROM files WHERE id=? AND user=?').get(f.id, req.user.name);
  res.set({ 'Content-Type': 'application/octet-stream', 'Cache-Control': 'private, no-store' }).send(thumbnail);
});
app.post('/api/files/:id/access', auth, (req, res) => {   // powers "Recently opened" on the Home page
  const f = owned(req, 'ready');
  if (!f) return res.status(404).json({ error: 'Not found' });
  db.prepare('UPDATE files SET accessed=? WHERE id=?').run(Date.now(), f.id);
  res.json({ ok: true });
});
app.post('/api/files/bulk', auth, (req, res) => {
  const { action, ids } = req.body;
  if (!['trash', 'restore', 'delete'].includes(action) || !Array.isArray(ids) || ids.length < 1 || ids.length > 500 ||
      !ids.every(i => typeof i === 'string' && ID.test(i))) return res.status(400).json({ error: 'Bad request' });
  const user = req.user.name;
  const stmt = db.prepare({
    trash: "UPDATE files SET deleted_at=? WHERE id=? AND user=? AND status='ready' AND deleted_at IS NULL",
    restore: 'UPDATE files SET deleted_at=NULL WHERE id=? AND user=? AND deleted_at IS NOT NULL',
    delete: 'DELETE FROM files WHERE id=? AND user=? AND deleted_at IS NOT NULL',   // permanent delete only from the bin
  }[action]);
  const hit = [];
  db.transaction(list => { for (const id of list) { const r = action === 'trash' ? stmt.run(Date.now(), id, user) : stmt.run(id, user); if (r.changes) hit.push(id); } })([...new Set(ids)]);
  if (action === 'delete') hit.forEach(id => fs.rmSync(blobDir(user, id), { recursive: true, force: true }));
  res.json({ ok: true, changed: hit.length });
});
app.post('/api/files/:id/trash', auth, (req, res) => { const f = owned(req); if (!f) return res.status(404).json({ error: 'Not found' }); db.prepare('UPDATE files SET deleted_at=? WHERE id=?').run(Date.now(), f.id); res.json({ ok: true }); });
app.post('/api/files/:id/restore', auth, (req, res) => { const f = owned(req); if (!f) return res.status(404).json({ error: 'Not found' }); db.prepare('UPDATE files SET deleted_at=NULL WHERE id=?').run(f.id); res.json({ ok: true }); });
const destroy = (user, id) => { db.prepare('DELETE FROM files WHERE id=? AND user=?').run(id, user); fs.rmSync(blobDir(user, id), { recursive: true, force: true }); };
app.delete('/api/files/:id', auth, (req, res) => { const f = owned(req); if (!f) return res.status(404).json({ error: 'Not found' }); destroy(req.user.name, f.id); res.json({ ok: true }); });
app.delete('/api/bin', auth, (req, res) => {
  db.prepare('SELECT id FROM files WHERE user=? AND deleted_at IS NOT NULL').all(req.user.name).forEach(r => destroy(req.user.name, r.id));
  res.json({ ok: true });
});

app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
app.use(express.static(path.join(__dirname, 'public'), {
  maxAge: '1h',
  setHeaders(res, file) {
    if (path.basename(file) === 'index.html') res.setHeader('Cache-Control', 'no-cache');
  },
}));
app.use((err, req, res, next) => { if (!err.status || err.status >= 500) console.error(err); res.status(err.status || 500).json({ error: err.status === 413 ? 'Too large' : 'Request failed' }); });

// ---- Background jobs: 30-day bin purge, stale uploads, expired sessions, scheduled backups ----
function purge() {
  const binCut = Date.now() - cfg.BIN_DAYS * 864e5;
  db.prepare('SELECT id,user FROM files WHERE deleted_at IS NOT NULL AND deleted_at<?').all(binCut).forEach(r => destroy(r.user, r.id));
  db.prepare("SELECT id,user FROM files WHERE status='uploading' AND created<?").all(Date.now() - 864e5).forEach(r => destroy(r.user, r.id));
  db.prepare('DELETE FROM sessions WHERE expires<?').run(Date.now());
}
purge(); setInterval(purge, 36e5).unref();
const backup = () => runBackup(db).then(f => console.log('[backup] done', f)).catch(e => console.error('[backup] failed:', e.message));
setTimeout(backup, 60e3).unref(); setInterval(backup, cfg.BACKUP_EVERY_H * 36e5).unref();

// ---- Listen ----
if (cfg.TLS_CERT && cfg.TLS_KEY) {
  https.createServer({ cert: fs.readFileSync(cfg.TLS_CERT), key: fs.readFileSync(cfg.TLS_KEY), minVersion: 'TLSv1.2' }, app)
    .listen(cfg.PORT, () => console.log('Enviro (HTTPS) on port', cfg.PORT));
  if (cfg.HTTP_PORT) http.createServer((q, s) => { s.writeHead(308, { Location: cfg.PUBLIC_URL + q.url }); s.end(); }).listen(cfg.HTTP_PORT);
} else {
  app.listen(cfg.PORT, cfg.TRUST_PROXY ? '0.0.0.0' : '127.0.0.1', () => console.log('Enviro on port', cfg.PORT, cfg.TRUST_PROXY ? '(behind reverse proxy)' : cfg.DEV ? '(DEV, insecure)' : ''));
}
