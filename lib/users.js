'use strict';
// Accounts live in ONE encrypted file (AES-256-GCM, key derived from ENVIRO_SECRET).
// Only the server controller can add accounts (cli.js -> createUser). There is no sign-up endpoint.
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const cfg = require('./config');
const FILE = path.join(cfg.DATA, 'users.enc');
const NAME = /^[a-z0-9_.-]{3,32}$/;
let cache = null, mtime = 0;

const fileKey = salt => {
  if (cfg.SECRET.length < 16) throw new Error('ENVIRO_SECRET must be set (16+ characters).');
  return crypto.scryptSync(cfg.SECRET, salt, 32);
};
function load() {
  if (!fs.existsSync(FILE)) return { users: {} };
  const st = fs.statSync(FILE);
  if (cache && st.mtimeMs === mtime) return cache;
  const b = fs.readFileSync(FILE);
  const d = crypto.createDecipheriv('aes-256-gcm', fileKey(b.subarray(0, 16)), b.subarray(16, 28));
  d.setAuthTag(b.subarray(28, 44));
  cache = JSON.parse(Buffer.concat([d.update(b.subarray(44)), d.final()]).toString());
  mtime = st.mtimeMs;
  return cache;
}
function save(db) {
  fs.mkdirSync(cfg.DATA, { recursive: true, mode: 0o700 });
  const salt = crypto.randomBytes(16), iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', fileKey(salt), iv);
  const ct = Buffer.concat([c.update(JSON.stringify(db)), c.final()]);
  const tmp = FILE + '.tmp';
  const fd = fs.openSync(tmp, 'w', 0o600);
  try { fs.writeSync(fd, Buffer.concat([salt, iv, c.getAuthTag(), ct])); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, FILE);   // atomic swap: readers see the old file or the new one, never half of one
  cache = db; mtime = fs.statSync(FILE).mtimeMs;
}

// The browser derives 64 bytes with PBKDF2-SHA256 (600k rounds): first 32 = login secret, last 32 = vault key.
// The vault key never leaves the browser. The server only ever stores a scrypt hash of the login secret.
const hashSecret = (secret, salt = crypto.randomBytes(16)) =>
  ({ s: salt.toString('base64'), h: crypto.scryptSync(secret, salt, 32).toString('base64') });
const DUMMY = hashSecret('dummy');
function verify(user, secret) {
  const rec = user ? user.auth : DUMMY;
  const h = crypto.scryptSync(String(secret), Buffer.from(rec.s, 'base64'), 32);
  return crypto.timingSafeEqual(h, Buffer.from(rec.h, 'base64')) && !!user;
}
const fakeSalt = name => crypto.createHmac('sha256', cfg.SECRET).update('salt:' + name).digest().subarray(0, 16).toString('base64');

const get = n => { const u = load().users[n]; return u ? { name: n, ...u } : null; };
const list = () => Object.entries(load().users).map(([name, u]) => ({ name, ...u }));
function mutate(fn) { const db = load(); fn(db); save(db); }

function createUser({ name, password, quotaGb }) {
  if (!NAME.test(name)) throw new Error('Username must be 3-32 chars: a-z 0-9 _ . -');
  if (get(name)) throw new Error('That user already exists.');
  password = password || crypto.randomBytes(12).toString('base64url');
  const salt = crypto.randomBytes(16);
  const bits = crypto.pbkdf2Sync(password, salt, 600000, 64, 'sha256');
  mutate(db => {
    db.users[name] = {
      salt: salt.toString('base64'), auth: hashSecret(bits.subarray(0, 32).toString('base64')),
      wrapped: null,
      quotaBytes: (quotaGb || cfg.DEFAULT_QUOTA_GB) * 1024 ** 3, created: Date.now(),
    };
  });
  return password;
}
const update = (name, patch) => mutate(db => { Object.assign(db.users[name], patch); });
const setAuth = (name, salt, secret) => update(name, { salt, auth: hashSecret(secret) });
const remove = name => mutate(db => { delete db.users[name]; });

module.exports = { NAME, get, list, createUser, update, setAuth, remove, verify, fakeSalt };
