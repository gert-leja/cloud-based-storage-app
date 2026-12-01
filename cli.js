#!/usr/bin/env node
'use strict';
// Server-controller tool. This is the ONLY way to create accounts.
const fs = require('fs'), path = require('path');
const cfg = require('./lib/config'), users = require('./lib/users');
const [cmd, name, ...rest] = process.argv.slice(2);
const opt = k => { const i = rest.indexOf('--' + k); return i >= 0 ? rest[i + 1] : undefined; };
const usage = () => console.log(`Usage:
  node cli.js add-user <name> [--password <temp>] [--quota-gb 50]
  node cli.js list-users
  node cli.js set-quota <name> <gb>
  node cli.js remove-user <name>      (also deletes that user's stored files)
  node cli.js maint-banner "<text>"   (show a banner on every screen; "" removes it)
  node cli.js maint-banner            (show the current banner)
  node cli.js active-uploads [--within 60] [--wait [--timeout <s>] [--interval 5]]
                                      (who is uploading right now; --wait blocks until nobody is)
  node cli.js signout-all [--force]   (end every session; refuses while uploads are running unless --force)
  node cli.js backup`);
// ---- helpers for active-uploads / signout-all ----
const args = process.argv.slice(3);
const has = k => args.includes('--' + k);
const val = k => { const i = args.indexOf('--' + k); return i >= 0 ? args[i + 1] : undefined; };
const ago = ms => { const s = Math.max(0, Math.round((Date.now() - ms) / 1000)); return s < 60 ? `${s}s ago` : `${Math.round(s / 60)}m ago`; };
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
// "Busy" = a user has an upload with activity inside the window, OR finished one inside the window
// (they may be between two files of a queue, so a quiet instant must not look like "idle").
function busyReport(db, within) {
  const since = Date.now() - within * 1000;
  const uploading = db.prepare("SELECT id,user,size,chunks,touched FROM files WHERE status='uploading' AND touched>? ORDER BY user,touched DESC").all(since).map(r => {
    let done = 0; try { done = fs.readdirSync(path.join(cfg.DATA, 'blobs', r.user, r.id)).filter(n => /^\d+$/.test(n)).length; } catch {}
    return { ...r, done };
  });
  const recent = db.prepare("SELECT user, COUNT(*) n, MAX(touched) t FROM files WHERE status='ready' AND touched>? GROUP BY user").all(since);
  const stale = db.prepare("SELECT COUNT(*) n FROM files WHERE status='uploading' AND (touched IS NULL OR touched<=?)").get(since).n;
  const names = [...new Set([...uploading.map(r => r.user), ...recent.map(r => r.user)])];
  return { uploading, recent, stale, names, busy: names.length, within };
}
function printReport(b) {
  const byUser = {};
  for (const r of b.uploading) (byUser[r.user] ||= []).push(r);
  if (b.uploading.length) {
    console.log(`Uploading right now (activity in the last ${b.within}s):`);
    for (const [u, rows] of Object.entries(byUser))
      console.log(`  ${u.padEnd(16)} ${plural(rows.length, 'file')}: ` + rows.map(r => `${r.done}/${r.chunks} chunks (${(r.size / 1048576).toFixed(1)} MB)`).join(', ') + `   last activity ${ago(Math.max(...rows.map(r => r.touched)))}`);
  }
  const justDone = b.recent.filter(r => !byUser[r.user]);
  if (justDone.length) {
    console.log(`Finished an upload in the last ${b.within}s (may have more files queued):`);
    justDone.forEach(r => console.log(`  ${r.user.padEnd(16)} ${plural(r.n, 'file')}   last activity ${ago(r.t)}`));
  }
  console.log(b.busy ? `\n${plural(b.busy, 'user')} busy uploading: not a good moment to restart.` : 'No uploads in progress. Safe to update.');
  if (b.stale) console.log(`(${plural(b.stale, 'abandoned partial upload')} with no recent activity; removed automatically after 24 hours.)`);
}

(async () => {
  try {
    if (cmd === 'add-user') {
      const pw = users.createUser({ name, password: opt('password'), quotaGb: +opt('quota-gb') || undefined });
      console.log(`Created "${name}".\nTemporary password: ${pw}\nThey will be asked to choose their own password at first sign-in.`);
    } else if (cmd === 'list-users') {
      const db = require('./lib/db');
      for (const u of users.list()) {
        const used = db.prepare('SELECT COALESCE(SUM(size + COALESCE(length(thumbnail),0)),0) s FROM files WHERE user=?').get(u.name).s;
        console.log(`${u.name}\t${(used / 1024 ** 3).toFixed(2)} / ${(u.quotaBytes / 1024 ** 3).toFixed(0)} GB\tsetup=${u.wrapped ? 'done' : 'pending'}`);
      }
    } else if (cmd === 'set-quota') { users.update(name, { quotaBytes: +rest[0] * 1024 ** 3 }); console.log('Updated.');
    } else if (cmd === 'remove-user') {
      const db = require('./lib/db');
      db.prepare('DELETE FROM files WHERE user=?').run(name);
      db.prepare('DELETE FROM sessions WHERE user=?').run(name);
      db.prepare('DELETE FROM login_history WHERE user=?').run(name);
      fs.rmSync(path.join(cfg.DATA, 'blobs', name), { recursive: true, force: true });
      users.remove(name); console.log('Removed.');
    } else if (cmd === 'maint-banner') {
      const db = require('./lib/db');
      if (name === undefined) {
        const r = db.prepare("SELECT value FROM settings WHERE key='maint_banner'").get();
        console.log(r && r.value ? `Banner is ON: ${r.value}` : 'No banner is set.'); return;
      }
      const text = [name, ...rest].join(' ').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
      if (text.length > 300) throw new Error(`Banner is ${text.length} characters; the limit is 300.`);
      if (!text) { db.prepare("DELETE FROM settings WHERE key='maint_banner'").run(); console.log('Banner removed.'); }
      else { db.prepare("INSERT INTO settings(key,value) VALUES('maint_banner',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(text); console.log('Banner set. Users see it within a minute:\n  ' + text); }
    } else if (cmd === 'active-uploads') {
      const db = require('./lib/db'), within = +val('within') || 60;
      let b = busyReport(db, within);
      if (has('wait')) {
        const limit = (+val('timeout') || 0) * 1000, every = (+val('interval') || 5) * 1000, t0 = Date.now();
        while (b.busy) {
          if (limit && Date.now() - t0 >= limit) { printReport(b); console.error('\nTimed out waiting for uploads to finish.'); process.exitCode = 2; return; }
          console.log(`${new Date().toLocaleTimeString()}  waiting for ${b.names.join(', ')} ...`);
          await new Promise(r => setTimeout(r, every)); b = busyReport(db, within);
        }
        console.log('All clear: no uploads in progress. Safe to update.'); return;
      }
      printReport(b); process.exitCode = b.busy ? 3 : 0;   // exit code 3 = people are uploading
    } else if (cmd === 'signout-all') {
      const db = require('./lib/db'), b = busyReport(db, +val('within') || 60);
      if (b.busy && !has('force')) {
        printReport(b);
        console.error('\nNobody was signed out. Wait for the uploads to finish (active-uploads --wait) or add --force to sign everyone out anyway.');
        process.exitCode = 3; return;
      }
      const people = db.prepare('SELECT COUNT(DISTINCT user) n FROM sessions').get().n;
      const n = db.prepare('DELETE FROM sessions').run().changes;
      console.log(`Signed out ${plural(people, 'user')} (${plural(n, 'session')}). They'll see the sign-in page on their next click.` + (b.busy ? ' (Forced: uploads in progress will fail and need re-uploading.)' : ''));
    } else if (cmd === 'backup') {
      console.log('Backup written:', await require('./lib/backup').runBackup(require('./lib/db')));
    } else usage();
  } catch (e) { console.error('Error:', e.message); process.exit(1); }
})();
