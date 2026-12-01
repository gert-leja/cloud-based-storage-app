'use strict';
// Backs up: users.enc + a consistent SQLite snapshot (small tar.gz, kept locally and pushed offsite)
// and syncs the encrypted file blobs offsite with rclone (incremental). Everything is already
// encrypted, so the offsite provider never sees readable data.
//
// Safety rules:
//  - An archive is written as *.partial, test-read end to end, and only then renamed into place,
//    so a crash or a full disk can never leave a half-written file that looks like a valid backup.
//  - Offsite blob sync is skipped if the local blobs folder looks incomplete, so a damaged server
//    can't overwrite a good offsite copy.
const fs = require('fs'), path = require('path'), { execFile } = require('child_process');
const cfg = require('./config');
const run = (cmd, args) => new Promise((res, rej) =>
  execFile(cmd, args, { maxBuffer: 1 << 24 }, (err, out, errout) => err ? rej(new Error(`${cmd}: ${errout || err.message}`)) : res(out)));

// Keep at most cfg.MAX_BACKUPS finished archives; the oldest are deleted first.
// Only files named enviro-db-*.tar.gz are touched, so anything else you put there is safe.
function pruneBackups() {
  const mine = fs.readdirSync(cfg.BACKUP_DIR).filter(f => /^enviro-db-.*\.tar\.gz$/.test(f)).sort(); // ISO timestamps sort oldest-first
  const extra = mine.length - cfg.MAX_BACKUPS;
  if (extra > 0) mine.slice(0, extra).forEach(f => fs.rmSync(path.join(cfg.BACKUP_DIR, f)));
}
// Remove leftovers from a backup that was killed part-way (older than 1 hour, so a running one is never touched)
function cleanStale() {
  for (const f of fs.readdirSync(cfg.BACKUP_DIR)) {
    if (!/^enviro-.*(\.partial|\.sqlite)$/.test(f)) continue;
    const p = path.join(cfg.BACKUP_DIR, f);
    if (Date.now() - fs.statSync(p).mtimeMs > 36e5) fs.rmSync(p, { force: true });
  }
}
// Does the blobs folder have the data the database says exists? (tolerates a few missing, not a wipe)
function blobsLookComplete(db) {
  const rows = db.prepare("SELECT user,id FROM files WHERE status='ready'").all();
  if (!rows.length) return { ok: true, missing: 0, total: 0 };
  const missing = rows.filter(r => !fs.existsSync(path.join(cfg.DATA, 'blobs', r.user, r.id))).length;
  return { ok: missing / rows.length <= 0.1, missing, total: rows.length };
}

async function runBackup(db) {
  fs.mkdirSync(cfg.BACKUP_DIR, { recursive: true, mode: 0o700 });
  cleanStale();
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const snap = path.join(cfg.BACKUP_DIR, `enviro-${stamp}.sqlite`);
  const archive = path.join(cfg.BACKUP_DIR, `enviro-db-${stamp}.tar.gz`), partial = archive + '.partial';
  try {
    await db.backup(snap);
    const items = ['-C', cfg.BACKUP_DIR, path.basename(snap)];
    if (fs.existsSync(path.join(cfg.DATA, 'users.enc'))) items.push('-C', cfg.DATA, 'users.enc');
    await run('tar', ['-czf', partial, ...items]);
    await run('tar', ['-tzf', partial]);       // read the whole archive back: fails if it is truncated or corrupt
    fs.chmodSync(partial, 0o600);
    fs.renameSync(partial, archive);            // only now does it count as a backup
  } finally {
    fs.rmSync(snap, { force: true }); fs.rmSync(partial, { force: true });
  }
  pruneBackups();

  if (cfg.RCLONE_REMOTE) {
    await run('rclone', ['copy', archive, `${cfg.RCLONE_REMOTE}/db`]);
    const blobs = path.join(cfg.DATA, 'blobs');
    const chk = blobsLookComplete(db);
    if (!chk.ok || (chk.total && !fs.existsSync(blobs)))
      throw new Error(`Offsite file sync skipped: ${chk.missing} of ${chk.total} files in the database have no data on disk. Not syncing so the offsite copy isn't overwritten with an incomplete one.`);
    if (fs.existsSync(blobs)) await run('rclone', ['sync', '--exclude', '*.tmp', blobs, `${cfg.RCLONE_REMOTE}/blobs`]);
  } else {
    console.warn('[backup] RCLONE_REMOTE not set: only a local copy was made. Configure an offsite remote!');
  }
  return archive;
}
module.exports = { runBackup, pruneBackups };
