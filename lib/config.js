'use strict';
const path = require('path');
const e = process.env;
module.exports = {
  DATA: path.resolve(e.DATA_DIR || './data'),
  PORT: +e.PORT || 3000,
  HTTP_PORT: +e.HTTP_PORT || 0,
  SECRET: e.ENVIRO_SECRET || '',
  PUBLIC_URL: (e.PUBLIC_URL || '').replace(/\/$/, ''),
  DEV: e.DEV_INSECURE === '1',
  TRUST_PROXY: e.TRUST_PROXY === '1',
  TLS_CERT: e.TLS_CERT, TLS_KEY: e.TLS_KEY,
  BACKUP_DIR: path.resolve(e.BACKUP_DIR || './backups'),
  BACKUP_EVERY_H: +e.BACKUP_EVERY_HOURS || 24,
  MAX_BACKUPS: +e.BACKUP_KEEP || 15,
  RCLONE_REMOTE: e.RCLONE_REMOTE,
  DEFAULT_QUOTA_GB: 50,
  BIN_DAYS: 30,
  CHUNK: 4 * 1024 * 1024, // plaintext chunk size; must match public/app.js
  OVERHEAD: 28,           // 12-byte IV + 16-byte GCM tag per chunk
};
