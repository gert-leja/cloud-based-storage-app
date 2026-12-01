'use strict';
const fs = require('fs'), path = require('path');
const Database = require('better-sqlite3');
const cfg = require('./config');
fs.mkdirSync(cfg.DATA, { recursive: true, mode: 0o700 });
const db = new Database(path.join(cfg.DATA, 'enviro.db'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS files(
  id TEXT PRIMARY KEY, user TEXT NOT NULL, meta TEXT NOT NULL,
  size INTEGER NOT NULL, chunks INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'uploading', created INTEGER NOT NULL, deleted_at INTEGER, accessed INTEGER, touched INTEGER);
CREATE INDEX IF NOT EXISTS files_user ON files(user, status, deleted_at);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY, user TEXT NOT NULL, method TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS login_history(
  id INTEGER PRIMARY KEY, user TEXT NOT NULL, logged_at INTEGER NOT NULL, ip TEXT NOT NULL, device TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS login_history_user ON login_history(user, id DESC);
`);
const cols = db.prepare('PRAGMA table_info(files)').all().map(c => c.name);   // upgrade older databases in place
for (const col of ['accessed', 'touched']) if (!cols.includes(col)) db.exec(`ALTER TABLE files ADD COLUMN ${col} INTEGER`);
if (!cols.includes('thumbnail')) db.exec('ALTER TABLE files ADD COLUMN thumbnail BLOB');
module.exports = db;
