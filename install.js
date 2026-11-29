#!/usr/bin/env node
'use strict';
/* ProctorX installer — the code is encrypted; nothing is unpacked or installed without the install password.
   Needs Node.js 22.5+ and no other software.

     node install.js                         # asks for the password, unpacks into ./proctorx
     node install.js --out /opt/proctorx     # choose the folder
     node install.js --check                 # only verify the password, change nothing
   Non-interactive (servers, Docker builds):  PX_PASSWORD=… node install.js --out /src --yes
*/
const fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto'), zlib = require('node:zlib');
const args = process.argv.slice(2); const arg = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const PKG = path.resolve(arg('--package', path.join(__dirname, 'dist', 'proctorx.pxpkg')));
const OUT = path.resolve(arg('--out', path.join(process.cwd(), 'proctorx')));
const CHECK = args.includes('--check'), YES = args.includes('--yes');
const die = (m, code = 1) => { console.error('\x1b[31m✖ ' + m + '\x1b[0m'); process.exit(code); };

function askHidden(q) {
  return new Promise(resolve => {
    let fd; try { fd = fs.openSync('/dev/tty', 'r+'); } catch { die('No terminal to ask for the password. Set PX_PASSWORD instead.'); }
    const input = new (require('node:tty').ReadStream)(fd); const out = fs.createWriteStream(null, { fd });
    out.write(q); input.setRawMode(true); let s = '';
    input.on('data', b => { for (const c of b.toString('utf8')) { if (c === '\r' || c === '\n') { input.setRawMode(false); input.destroy(); out.write('\n'); return resolve(s); } if (c === '\u0003') { input.setRawMode(false); process.exit(130); } if (c === '\u007f' || c === '\b') s = s.slice(0, -1); else { s += c; out.write('•'); } } });
  });
}
function decrypt(buf, pw) {
  if (buf.length < 70 || buf.toString('latin1', 0, 6) !== 'PXPKG1') die('This is not an Exam DivyaDrishti package.');
  const logN = buf[6]; if (logN < 14 || logN > 20) die('Damaged package header.');
  const header = buf.subarray(0, 7 + 16 + 12), salt = buf.subarray(7, 23), iv = buf.subarray(23, 35), tag = buf.subarray(35, 51), body = buf.subarray(51);
  const key = crypto.scryptSync(pw, salt, 32, { N: 2 ** logN, r: 8, p: 1, maxmem: 512 * 1024 * 1024 });
  try { const d = crypto.createDecipheriv('aes-256-gcm', key, iv); d.setAAD(header); d.setAuthTag(tag); return Buffer.concat([d.update(body), d.final()]); }
  catch { return null; }
}
function unzip(buf) {
  let e = buf.length - 22; while (e >= 0 && buf.readUInt32LE(e) !== 0x06054b50) e--; if (e < 0) die('Damaged package.');
  const n = buf.readUInt16LE(e + 10); let p = buf.readUInt32LE(e + 16); const files = new Map();
  for (let i = 0; i < n; i++) {
    const method = buf.readUInt16LE(p + 10), csize = buf.readUInt32LE(p + 20), nl = buf.readUInt16LE(p + 28), xl = buf.readUInt16LE(p + 30), cl = buf.readUInt16LE(p + 32), lo = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nl); p += 46 + nl + xl + cl;
    const ds = lo + 30 + buf.readUInt16LE(lo + 26) + buf.readUInt16LE(lo + 28); const raw = buf.subarray(ds, ds + csize);
    files.set(name, method === 8 ? zlib.inflateRawSync(raw) : Buffer.from(raw));
  }
  return files;
}
(async () => {
  if (+process.versions.node.split('.')[0] < 22) die('Node.js 22.5 or newer is required.');
  if (!fs.existsSync(PKG)) die('Package not found: ' + PKG);
  const buf = fs.readFileSync(PKG);
  console.log('\x1b[1mExam DivyaDrishti installer\x1b[0m — Yash Infotech Pvt. Ltd.\nThis software is protected. Enter the install password given to you by Yash Infotech.');
  let zip = null;
  for (let tries = 1; tries <= 3 && !zip; tries++) {
    const pw = process.env.PX_PASSWORD && tries === 1 ? process.env.PX_PASSWORD : await askHidden('Install password: ');
    zip = decrypt(buf, pw);
    if (!zip) { if (process.env.PX_PASSWORD) die('Wrong install password (PX_PASSWORD).'); console.error('\x1b[31mWrong password.\x1b[0m' + (tries < 3 ? ' Try again.' : '')); await new Promise(r => setTimeout(r, 1500 * tries)); }
  }
  if (!zip) die('Too many wrong passwords. Nothing was installed.', 2);
  const files = unzip(zip); const man = JSON.parse((files.get('MANIFEST.json') || '{}').toString());
  for (const [name, data] of files) if (name !== 'MANIFEST.json' && man.sha256[name] !== crypto.createHash('sha256').update(data).digest('hex')) die('Integrity check failed for ' + name + '. Nothing was installed.');
  console.log(`\x1b[32m✔ Password accepted.\x1b[0m Exam DivyaDrishti ${man.version} (${man.files} files, integrity verified).`);
  if (CHECK) return;
  if (fs.existsSync(path.join(OUT, 'server.js')) && !YES) { process.stdout.write(`Update the existing installation in ${OUT}? Your data and .env are kept. [y/N] `); const a = await new Promise(r => process.stdin.once('data', d => r(String(d).trim()))); if (!/^y/i.test(a)) die('Cancelled.', 0); }
  for (const [name, data] of files) {
    if (name === 'MANIFEST.json' || name.endsWith('/')) continue;
    const dest = path.join(OUT, name); if (!dest.startsWith(OUT + path.sep)) die('Unsafe path in package: ' + name);
    fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o755 }); fs.writeFileSync(dest, data, { mode: name.endsWith('.sh') ? 0o755 : 0o644 }); fs.chmodSync(dest, name.endsWith('.sh') ? 0o755 : 0o644);
  }
  try { fs.chmodSync(OUT, 0o750); } catch { } /* only the owner (root) and its group can enter the folder */
  console.log(`Installed into ${OUT}\nNext: cd ${OUT} && cp .env.example .env (fill it in) && docker compose up -d   — or: npm run demo`);
})();
