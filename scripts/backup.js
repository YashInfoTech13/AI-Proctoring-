// Consistent online backup of the database (safe while the server runs).
// Usage: node --no-warnings scripts/backup.js [targetDir]     — also copy DATA_DIR/secret.key once, somewhere safe.
const path = require('node:path'), fs = require('node:fs');
const { DatabaseSync } = require('node:sqlite');
const dataDir = path.resolve(process.env.DATA_DIR || path.join(__dirname, '..', 'data'));
const outDir = path.resolve(process.argv[2] || path.join(__dirname, '..', 'backups'));
fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
const out = path.join(outDir, `proctorx-${new Date().toISOString().replace(/[:.]/g, '-')}.db`);
const db = new DatabaseSync(path.join(dataDir, 'proctorx.db'));
db.exec(`VACUUM INTO '${out.replace(/'/g, "''")}'`);
db.close();
fs.chmodSync(out, 0o600);
console.log('Backup written to', out);
