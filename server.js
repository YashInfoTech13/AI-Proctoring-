'use strict';
/*
 * ProctorX — secure online exam proctoring server.
 * Zero npm dependencies: Node.js >= 22.5 (built-in node:sqlite, node:crypto, node:http).
 * Run:  node --no-warnings server.js      (see README.md for production settings)
 */
const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { promisify } = require('node:util');
const { DatabaseSync } = require('node:sqlite');
const scrypt = promisify(crypto.scrypt);

/* ------------------------------------------------------------------ config */
const env = process.env;
const CFG = {
  port: +env.PORT || 8080,
  host: env.HOST || '0.0.0.0',
  dataDir: path.resolve(env.DATA_DIR || path.join(__dirname, 'data')),
  trustProxy: env.TRUST_PROXY === '1',
  secure: env.COOKIE_SECURE !== '0',
  demo: env.DEMO_MODE === '1',
  org: (env.ORG_NAME || 'ProctorX').slice(0, 60),
  idle: (+env.SESSION_IDLE_MIN || 30) * 60e3,
  abs: (+env.SESSION_MAX_HOURS || 12) * 3600e3,
  grace: 10e3,
  loginPerIp: +env.LOGIN_LIMIT_PER_IP || 300,
};
const MIN = 60e3, DAY = 864e5, now = () => Date.now();
const say = (...a) => console.log(new Date().toISOString(), ...a);

/* ------------------------------------------------------------------ code runner: separate container in production (RUNNER_URL), embedded for demos */
const RUNNER = env.RUNNER_URL ? (() => {
  let cache = { languages: {}, isolation: { remote: true } };
  const call = async (p, body) => { const r = await fetch(env.RUNNER_URL.replace(/\/$/, '') + p, { method: body ? 'POST' : 'GET', headers: { 'Content-Type': 'application/json', 'X-Runner-Token': env.RUNNER_TOKEN || '' }, body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(180e3) }); if (!r.ok) throw new Error('runner ' + r.status); return r.json(); };
  const refresh = () => call('/info').then(i => { cache = { ...i, isolation: { ...i.isolation, remote: true } }; }).catch(e => console.log('Runner not reachable yet:', e.message));
  refresh(); setInterval(refresh, 60e3).unref();
  return { run: job => call('/run', job), info: () => cache };
})() : require('./runner.js');

/* ------------------------------------------------------------------ secrets */
fs.mkdirSync(CFG.dataDir, { recursive: true, mode: 0o700 });
let SECRET = env.APP_SECRET;
const keyFile = path.join(CFG.dataDir, 'secret.key');
if (!SECRET) {
  if (fs.existsSync(keyFile)) SECRET = fs.readFileSync(keyFile, 'utf8').trim();
  else { SECRET = crypto.randomBytes(48).toString('base64url'); fs.writeFileSync(keyFile, SECRET, { mode: 0o600 }); say('Generated a new APP_SECRET in', keyFile, '— back this file up with the database.'); }
}
if (SECRET.length < 32) { console.error('APP_SECRET must be at least 32 characters.'); process.exit(1); }
const hk = info => Buffer.from(crypto.hkdfSync('sha256', SECRET, 'proctorx-v1', info, 32));
const K_ENC = hk('totp-at-rest'), K_SIGN = hk('result-certificate'), K_AUDIT = hk('audit-chain');
const seal = s => { const iv = crypto.randomBytes(12); const c = crypto.createCipheriv('aes-256-gcm', K_ENC, iv); const ct = Buffer.concat([c.update(s, 'utf8'), c.final()]); return Buffer.concat([iv, c.getAuthTag(), ct]).toString('base64url'); };
const unseal = b => { const x = Buffer.from(b, 'base64url'); const d = crypto.createDecipheriv('aes-256-gcm', K_ENC, x.subarray(0, 12)); d.setAuthTag(x.subarray(12, 28)); return Buffer.concat([d.update(x.subarray(28)), d.final()]).toString('utf8'); };
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const safeEq = (a, b) => { a = Buffer.from(String(a)); b = Buffer.from(String(b)); return a.length === b.length && crypto.timingSafeEqual(a, b); };
const rid = (p, n = 12) => p + crypto.randomBytes(n).toString('base64url');

/* ------------------------------------------------------------------ passwords + TOTP */
async function hashPw(pw) { const salt = crypto.randomBytes(16); const h = await scrypt(String(pw), salt, 64, { N: 16384, r: 8, p: 1 }); return `scrypt$16384$${salt.toString('base64url')}$${h.toString('base64url')}`; }
async function checkPw(pw, stored) { try { const [, n, s, h] = stored.split('$'); const d = await scrypt(String(pw), Buffer.from(s, 'base64url'), 64, { N: +n, r: 8, p: 1 }); return crypto.timingSafeEqual(d, Buffer.from(h, 'base64url')); } catch { return false; } }
function pwPolicy(pw, username) {
  if (typeof pw !== 'string' || pw.length < 10) return 'Use at least 10 characters.';
  if (pw.length > 128) return 'Use at most 128 characters.';
  if (!/[a-z]/i.test(pw) || !/\d/.test(pw)) return 'Use letters and at least one number.';
  if (username && pw.toLowerCase().includes(String(username).toLowerCase())) return 'Do not include your username.';
  if (/^(password|qwerty|12345|admin)/i.test(pw)) return 'That password is too easy to guess.';
  return '';
}
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32enc(buf) { let bits = '', out = ''; for (const b of buf) bits += b.toString(2).padStart(8, '0'); for (let i = 0; i < bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)]; return out; }
function b32dec(s) { let bits = ''; for (const c of String(s).toUpperCase()) { const v = B32.indexOf(c); if (v >= 0) bits += v.toString(2).padStart(5, '0'); } const o = Buffer.alloc(Math.floor(bits.length / 8)); for (let i = 0; i < o.length; i++) o[i] = parseInt(bits.substr(i * 8, 8), 2); return o; }
function totpAt(secret, step) { const buf = Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(step)); const h = crypto.createHmac('sha1', b32dec(secret)).update(buf).digest(); const o = h[19] & 15; return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0'); }
/* returns the matched time-step, or 0. Steps <= lastStep are refused so a code can never be replayed. */
function verifyTotp(secret, code, lastStep) { if (!/^\d{6}$/.test(code || '')) return 0; const st = Math.floor(now() / 30000); for (const d of [0, -1, 1]) { const s = st + d; if (s > (lastStep || 0) && safeEq(totpAt(secret, s), code)) return s; } return 0; }

/* ------------------------------------------------------------------ database */
const db = new DatabaseSync(path.join(CFG.dataDir, 'proctorx.db'));
db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS exams(id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS attempts(id TEXT PRIMARY KEY, exam_id TEXT NOT NULL, student_id TEXT NOT NULL, cert TEXT, data TEXT NOT NULL, UNIQUE(exam_id, student_id));
CREATE INDEX IF NOT EXISTS attempts_cert ON attempts(cert);
CREATE TABLE IF NOT EXISTS snaps(id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL, t INTEGER, why TEXT, sha TEXT, img TEXT);
CREATE INDEX IF NOT EXISTS snaps_attempt ON snaps(attempt_id);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, actor TEXT, role TEXT, ip TEXT, action TEXT, prev TEXT, hash TEXT);`);
const Q = {
  uU: db.prepare('INSERT INTO users(id,username,data) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET username=excluded.username, data=excluded.data'),
  uS: db.prepare('INSERT INTO sessions(id,data) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data'),
  dS: db.prepare('DELETE FROM sessions WHERE id=?'),
  uE: db.prepare('INSERT INTO exams(id,data) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data'),
  dE: db.prepare('DELETE FROM exams WHERE id=?'),
  uA: db.prepare('INSERT INTO attempts(id,exam_id,student_id,cert,data) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET cert=excluded.cert, data=excluded.data'),
  dA: db.prepare('DELETE FROM attempts WHERE id=?'),
  aByCert: db.prepare('SELECT id FROM attempts WHERE cert=?'),
  iSnap: db.prepare('INSERT INTO snaps(id,attempt_id,t,why,sha,img) VALUES(?,?,?,?,?,?)'),
  gSnap: db.prepare('SELECT * FROM snaps WHERE id=?'),
  lSnap: db.prepare('SELECT id,t,why,sha FROM snaps WHERE attempt_id=? ORDER BY t'),
  nSnap: db.prepare('SELECT count(*) AS n FROM snaps WHERE attempt_id=?'),
  dSnapA: db.prepare('DELETE FROM snaps WHERE attempt_id=?'),
  iAud: db.prepare('INSERT INTO audit(t,actor,role,ip,action,prev,hash) VALUES(?,?,?,?,?,?,?)'),
  lastAud: db.prepare('SELECT hash FROM audit ORDER BY seq DESC LIMIT 1'),
  lAud: db.prepare('SELECT * FROM audit ORDER BY seq DESC LIMIT ?'),
  allAud: db.prepare('SELECT * FROM audit ORDER BY seq'),
};
db.exec(`CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, t INTEGER, kind TEXT, sev TEXT, text TEXT, actor TEXT, ip TEXT, seen INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS colleges(id TEXT PRIMARY KEY, code TEXT UNIQUE NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS qbank(id TEXT PRIMARY KEY, cid TEXT NOT NULL, subject TEXT, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS qbank_cid ON qbank(cid, subject);`);
for (const [t, c] of [['audit', 'cid TEXT'], ['alerts', 'cid TEXT']]) { try { db.exec(`ALTER TABLE ${t} ADD COLUMN ${c}`); } catch { /* already there */ } }
Object.assign(Q, {
  iAud: db.prepare('INSERT INTO audit(t,actor,role,ip,action,prev,hash,cid) VALUES(?,?,?,?,?,?,?,?)'),
  lAudC: db.prepare('SELECT * FROM audit WHERE cid=? ORDER BY seq DESC LIMIT ?'),
  uC: db.prepare('INSERT INTO colleges(id,code,data) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET code=excluded.code, data=excluded.data'),
  uB: db.prepare('INSERT INTO qbank(id,cid,subject,data) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET subject=excluded.subject, data=excluded.data'),
  dB: db.prepare('DELETE FROM qbank WHERE id=?'),
});
const getSetting = (k, d) => { const r = db.prepare('SELECT v FROM settings WHERE k=?').get(k); return r ? JSON.parse(r.v) : d; };
const setSetting = (k, v) => db.prepare('INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').run(k, JSON.stringify(v));

/* ------------------------------------------------------------------ permissions: the admin decides what examiners may do */
const PERMS = {
  monitor: 'See the live monitor',
  watch: 'Open a candidate’s live window (camera, screen, current question)',
  message: 'Message candidates',
  extend: 'Give extra time',
  admit: 'Admit or refuse candidates in the lobby',
  roomscan: 'Ask a candidate to scan their room',
  terminate: 'End a candidate’s exam',
  review: 'Grade and give verdicts',
  evidence: 'See camera evidence and room scans',
  analytics: 'See analytics',
  collusion: 'Run the collusion scan',
  schedule: 'Create and edit their own exams',
  download: 'Download results and evidence reports',
  bank: 'Manage the question bank (upload, edit, templates)',
};
const DEFAULT_EX = { monitor: true, watch: true, message: true, extend: true, admit: true, roomscan: true, terminate: false, review: true, evidence: true, analytics: true, collusion: true, schedule: false, download: false, bank: true };
let ROLE_PERMS = getSetting('perms', { examiner: DEFAULT_EX });
function perms(u) {
  if (!u) return {};
  if (u.role === 'admin' || u.role === 'super') return Object.fromEntries(Object.keys(PERMS).map(k => [k, true]));
  if (u.role !== 'examiner') return {};
  const p = examinerDefaults(u.cid);
  for (const [k, v] of Object.entries(u.perms || {})) if (k in PERMS && typeof v === 'boolean') p[k] = v;
  return p;
}
const can = (u, p) => !!perms(u)[p];
function examinerDefaults(cid) { const c = cid && C.get(cid); return { ...DEFAULT_EX, ...(ROLE_PERMS.examiner || {}), ...((c && c.perms) || {}) }; }

const qAlert = db.prepare('INSERT INTO alerts(t,kind,sev,text,actor,ip,cid) VALUES(?,?,?,?,?,?,?)');
/* Security alerts go to every signed-in admin instantly and are kept for the alert centre. */
function alertAdmins(kind, sev, text, ctx) {
  const t = now(); const who = ctx && (ctx.real || ctx.user); const actor = who ? `${who.name} (${who.role})` : (ctx && ctx.actor) || 'system';
  const cid = (ctx && ((ctx.user && ctx.user.cid) || ctx.cid)) || null;
  const r = qAlert.run(t, kind, sev, String(text).slice(0, 400), actor, (ctx && ctx.ip) || '', cid);
  const a = { id: Number(r.lastInsertRowid), t, kind, sev, text: String(text).slice(0, 400), actor, ip: (ctx && ctx.ip) || '', cid };
  for (const c of streams) if ((c.user.role === 'admin' && c.user.cid === cid) || c.user.role === 'super') swrite(c, 'alert', a);
  return a;
}

const U = new Map(), S = new Map(), E = new Map(), A = new Map(), C = new Map(), B = new Map();
for (const r of db.prepare('SELECT data FROM colleges').all()) { const c = JSON.parse(r.data); C.set(c.id, c); }
for (const r of db.prepare('SELECT data FROM qbank').all()) { const q = JSON.parse(r.data); B.set(q.id, q); }
for (const r of db.prepare('SELECT data FROM users').all()) { const u = JSON.parse(r.data); U.set(u.id, u); }
for (const r of db.prepare('SELECT data FROM sessions').all()) { const s = JSON.parse(r.data); S.set(s.id, s); }
for (const r of db.prepare('SELECT data FROM exams').all()) { const e = JSON.parse(r.data); E.set(e.id, e); }
for (const r of db.prepare('SELECT data FROM attempts').all()) { const a = JSON.parse(r.data); A.set(a.id, a); }
/* a platform owner working inside a college acts through a temporary admin copy; saving it writes back to the real account */
const ukey = u => `${u.cid || '_'}/${u.username}`;
const saveU = u => { if (u._eph) { const r = U.get(u._eph); for (const k of Object.keys(u)) if (!['role', 'cid', '_eph'].includes(k)) r[k] = u[k]; u = r; } U.set(u.id, u); Q.uU.run(u.id, ukey(u), JSON.stringify(u)); };
const saveC = c => { C.set(c.id, c); Q.uC.run(c.id, c.code, JSON.stringify(c)); };
const saveB = q => { B.set(q.id, q); Q.uB.run(q.id, q.cid, q.subject || '', JSON.stringify(q)); };
const userIn = (cid, n) => { for (const u of U.values()) if ((u.cid || null) === (cid || null) && u.username === n) return u; return null; };
const collegeByCode = code => { code = String(code || '').trim().toUpperCase(); if (!code) return null; for (const c of C.values()) if (c.code === code) return c; return null; };
const orgName = cid => (C.get(cid) || {}).name || CFG.org;
const saveS = s => Q.uS.run(s.id, JSON.stringify(s));
const saveE = e => { E.set(e.id, e); Q.uE.run(e.id, JSON.stringify(e)); };
const dirty = new Set();
function saveA(a, immediate) { A.set(a.id, a); if (immediate) { Q.uA.run(a.id, a.examId, a.studentId, a.cert || null, JSON.stringify(a)); dirty.delete(a.id); } else dirty.add(a.id); }
function flush() { if (!dirty.size) return; db.exec('BEGIN'); try { for (const id of dirty) { const a = A.get(id); if (a) Q.uA.run(a.id, a.examId, a.studentId, a.cert || null, JSON.stringify(a)); } db.exec('COMMIT'); dirty.clear(); } catch (e) { db.exec('ROLLBACK'); say('flush failed', e.message); } }
setInterval(flush, 2000).unref();
/* one-time upgrade of a single-college database: everything moves into a default college */
if (!getSetting('mc_migrated', false)) {
  const legacy = [...U.values()].filter(u => u.role !== 'super' && !u.cid);
  if (legacy.length) {
    let c = [...C.values()][0];
    if (!c) { c = { id: 'c_main', code: String(env.DEFAULT_COLLEGE_CODE || 'MAIN').toUpperCase(), name: CFG.org, status: 'active', created: now(), subjects: [], perms: (ROLE_PERMS.examiner || {}) }; saveC(c); }
    for (const u of legacy) { u.cid = c.id; saveU(u); }
    for (const e of E.values()) if (!e.cid) { e.cid = c.id; saveE(e); }
    say(`Upgraded to multi-college: ${legacy.length} account(s) moved into college ${c.code}.`);
  }
  setSetting('mc_migrated', true);
}

/* ------------------------------------------------------------------ tamper-evident audit log (HMAC hash chain) */
let lastHash = (Q.lastAud.get() || {}).hash || 'genesis';
const audHash = (r, prev) => crypto.createHmac('sha256', K_AUDIT).update([r.t, r.actor, r.role, r.ip, r.action, prev].join('␟')).digest('hex');
function audit(ctx, action) {
  const cid = (ctx && ((ctx.user && ctx.user.cid) || ctx.cid)) || null; const col = cid && C.get(cid);
  const r = { t: now(), actor: 'system', role: '', ip: (ctx && ctx.ip) || '', action: ((col ? `[${col.code}] ` : '') + String(action)).slice(0, 640) };
  if (ctx && ctx.user) { r.actor = ctx.real ? `${ctx.real.name} (viewing as ${ctx.user.name})` : ctx.user.name; r.role = ctx.superUser ? 'super' : (ctx.real || ctx.user).role; }
  else if (ctx && ctx.actor) { r.actor = ctx.actor; r.role = ctx.role || ''; }
  const prev = lastHash; const hash = audHash(r, prev);
  Q.iAud.run(r.t, r.actor, r.role, r.ip, r.action, prev, hash, cid); lastHash = hash;
}
function verifyAudit() { let prev = 'genesis', n = 0; for (const r of Q.allAud.all()) { n++; if (r.prev !== prev || !safeEq(audHash(r, prev), r.hash)) return { ok: false, count: n, brokenAt: r.seq, t: r.t }; prev = r.hash; } return { ok: true, count: n }; }

/* ------------------------------------------------------------------ exam domain */
const VT = { save: 6, screen: 12, scanfail: 8, tab: 8, fs: 5, noface: 6, multi: 12, look: 3, cam: 10, frozen: 10, voice: 4, keys: 3, clip: 4, devtools: 6, idle: 2, display: 10, resize: 4, nocam: 15, offline: 6, device: 15, ip: 8, speed: 5, info: 0 };
const CLIENT_EVENTS = new Set(['save', 'screen', 'tab', 'fs', 'noface', 'multi', 'look', 'cam', 'frozen', 'voice', 'keys', 'clip', 'devtools', 'idle', 'display', 'resize', 'nocam']);
const FINAL = new Set(['submitted', 'auto-submitted', 'terminated']);
/* Camera must stay on until the end: each of these counts as one camera warning. Past the admin's limit the exam closes. */
const CAM_EVENTS = new Set(['nocam', 'cam', 'frozen', 'noface', 'multi']);
const camCount = a => (a.violations || []).filter(v => CAM_EVENTS.has(v.type)).length;
const camLimit = ex => (ex.camWarnings == null ? 3 : ex.camWarnings);
function camEnforce(a, ex, ctx) {
  if (!ex || !ex.camera || a.status !== 'in-progress') return false;
  const n = camCount(a), lim = camLimit(ex);
  if (n > lim) { if (ex.camAction === 'flag') { a.flagged = true; return false; } finalize(a, 'auto-submitted', `Camera warnings exceeded (${n} of ${lim} allowed) — the camera must stay on with your face visible`, ctx); return true; }
  return false;
}
const integ = v => Math.max(0, 100 - (v || []).reduce((s, x) => s + (VT[x.type] || 0), 0));
const countTabs = a => (a.violations || []).filter(v => v.type === 'tab').length;
const r1 = x => Math.round(x * 10) / 10;
const exStatus = e => { const t = now(); return t < e.start ? 'upcoming' : t <= e.start + e.window * MIN ? 'live' : 'closed'; };
const answersOpen = e => now() > e.start + (e.window + e.duration * 1.5 + 30) * MIN;
function shuffle(a) { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = crypto.randomInt(i + 1); [a[i], a[j]] = [a[j], a[i]]; } return a; }
function autoShort(q, v) { if (!v) return 0; const t = String(v).toLowerCase(); const k = q.keywords || []; const hit = k.filter(w => t.includes(w.toLowerCase())).length; return r1(q.marks * Math.min(1, hit / Math.max(1, Math.ceil(k.length * 0.6)))); }
/* model-answer matching: key-idea coverage + overall wording + phrasing, 0–100 */
const STOPW = new Set('a an the is are was were be been being of to in on for and or but with as by at from that this these those it its into than then so such which who whom what when where how why can could should would will shall may might do does did not no yes their there they them we our you your i he she his her also very just only about over under between both each other any some all more most less many much has have had having if because while'.split(' '));
const stemW = w => w.length > 4 ? w.replace(/(ations|ation|ings|ing|edly|ies|ied|ed|es|ly|s)$/, '') : w;
const termsOf = t => String(t || '').toLowerCase().replace(/[^a-z0-9\s]/g, ' ').split(/\s+/).filter(w => w && !STOPW.has(w)).map(stemW);
function similarity(ans, model, keywords = []) {
  const Aw = termsOf(ans), Mw = termsOf(model); if (!Aw.length || !Mw.length) return 0;
  const sA = new Set(Aw), sM = new Set(Mw); let hit = 0; for (const w of sM) if (sA.has(w)) hit++; const coverage = hit / sM.size;
  const tf = x => { const m = new Map(); for (const w of x) m.set(w, (m.get(w) || 0) + 1); return m; };
  const ta = tf(Aw), tm = tf(Mw); let dot = 0, na = 0, nm = 0; for (const [w, c] of ta) { na += c * c; if (tm.has(w)) dot += c * tm.get(w); } for (const c of tm.values()) nm += c * c;
  const cos = dot / Math.sqrt(na * nm);
  const bg = x => { const st = new Set(); for (let i = 0; i + 1 < x.length; i++) st.add(x[i] + ' ' + x[i + 1]); return st; };
  const bA = bg(Aw), bM = bg(Mw); let bh = 0; for (const b of bM) if (bA.has(b)) bh++; const phr = bM.size ? bh / bM.size : coverage;
  let sc = 0.55 * coverage + 0.3 * cos + 0.15 * Math.min(1, phr * 1.5);
  const kw = (keywords || []).map(k => termsOf(k).join(' ')).filter(Boolean);
  if (kw.length) { const joined = ' ' + Aw.join(' ') + ' '; sc = 0.75 * sc + 0.25 * kw.filter(k => joined.includes(' ' + k + ' ')).length / kw.length; }
  const lr = sA.size / sM.size; if (lr < 0.35) sc *= lr / 0.35;
  return Math.round(Math.min(1, sc * 1.15) * 100);
}
/* admin rule: at or above the threshold → full marks; below → proportional (default) or zero */
function marksFor(pct, thr, marks, mode) { if (pct >= thr) return marks; if (mode === 'zero') return 0; return Math.round(marks * pct / thr * 2) / 2; }
const normFill = (v, cs) => { let t = String(v ?? '').trim().replace(/\s+/g, ' '); return cs ? t : t.toLowerCase(); };
const OBJECTIVE = new Set(['mcq', 'tf', 'msq', 'num', 'fill']);

const qOf = (a, ex, id) => (a.qs && a.qs[id]) || ex.questions.find(q => q.id === id);
const aQs = (a, ex) => (a.order || []).map(id => qOf(a, ex, id)).filter(Boolean);
function grade(a) {
  const ex = E.get(a.examId); if (!ex) return a;
  let s = 0, m = 0; a.auto = {}; a.match = {}; a.qmarks = {};
  const qs = aQs(a, ex);
  const over = q => a.review && a.review.grades && a.review.grades[q.id] != null;
  for (const q of qs) {
    m += q.marks; const v = a.answers[q.id]; let got = 0; const empty = v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length);
    if (q.type === 'mcq' || q.type === 'tf') { if (!empty) got = +v === q.answer ? q.marks : -q.marks * (ex.negative || 0); }
    else if (q.type === 'msq') { if (!empty) { const sel = new Set(v.map(Number)), ok = new Set(q.answers); const wrong = [...sel].some(x => !ok.has(x)); got = wrong ? -q.marks * (ex.negative || 0) : Math.round(q.marks * [...sel].filter(x => ok.has(x)).length / ok.size * 2) / 2; } }
    else if (q.type === 'num') { const n = parseFloat(String(v ?? '').replace(/,/g, '')); if (!empty && Number.isFinite(n)) got = Math.abs(n - q.answer) <= (q.tol || 0) + 1e-9 ? q.marks : 0; }
    else if (q.type === 'fill') { if (!empty) got = (q.accepted || []).some(x => normFill(x, q.cs) === normFill(v, q.cs)) ? q.marks : 0; }
    else if (q.type === 'short') {
      if (q.model) { const pct = empty ? 0 : similarity(v, q.model, q.keywords); a.match[q.id] = pct; a.auto[q.id] = marksFor(pct, ex.matchPct ?? 80, q.marks, ex.belowMatch); }
      else a.auto[q.id] = autoShort(q, v);
      got = over(q) ? +a.review.grades[q.id] : a.auto[q.id];
    } else if (q.type === 'code') {
      const r = (a.codeRes || {})[q.id]; const pct = r ? r.pct : 0; a.match[q.id] = pct; a.auto[q.id] = marksFor(pct, ex.codePct ?? 80, q.marks, ex.belowMatch);
      got = over(q) ? +a.review.grades[q.id] : a.auto[q.id];
    }
    a.qmarks[q.id] = got; s += got;
  }
  a.max = m; a.score = r1(Math.max(0, s));
  if (a.review && a.review.verdict === 'malpractice') a.score = 0;
  a.pct = m ? r1(a.score / m * 100) : 0; a.integrity = integ(a.violations); a.tabs = countTabs(a);
  return a;
}
function signCert(a) { const msg = [a.id, a.studentId, a.examId, a.score, a.max, a.submittedAt, a.status, a.review ? a.review.verdict : ''].join('|'); return b32enc(crypto.createHmac('sha256', K_SIGN).update(msg).digest()).slice(0, 20).match(/.{5}/g).join('-'); }
function addViol(a, type, detail, t) { const v = { t: t || now(), type, detail: String(detail || '').slice(0, 200) }; a.violations.push(v); a.lastEvent = (LABEL[type] || type) + (detail ? ' — ' + v.detail : ''); if (VT[type] >= 6) a.alertAt = now(); return v; }
const LABEL = { save: 'Tried to save, print or download', screen: 'Screen sharing stopped', scanfail: 'Room scan not done', tab: 'Tab / window switch', fs: 'Left full screen', noface: 'Face not visible', multi: 'More than one person', look: 'Looking away', cam: 'Camera covered or dark', frozen: 'Camera feed frozen', voice: 'Voice or noise', keys: 'Blocked shortcut', clip: 'Copy / paste attempt', devtools: 'Developer tools', idle: 'Idle too long', display: 'Second display', resize: 'Window shrunk', nocam: 'Camera stopped', offline: 'Connection lost', device: 'Second device / session', ip: 'Network address changed', speed: 'Answer-speed anomaly', info: 'Note' };
function speedCheck(a) {
  const ex = E.get(a.examId); if (!ex) return;
  const mcq = aQs(a, ex).filter(q => q.type === 'mcq' && a.answers[q.id] != null);
  if (mcq.length < 4) return;
  const avgMs = mcq.reduce((s, q) => s + ((a.times || {})[q.id] || 0), 0) / mcq.length;
  const right = mcq.filter(q => +a.answers[q.id] === q.answer).length / mcq.length;
  if (avgMs < 4000 && right >= 0.8) addViol(a, 'speed', `${mcq.length} MCQs at ${(avgMs / 1000).toFixed(1)} s each with ${Math.round(right * 100)}% correct`);
}
function finalize(a, status, reason, ctx) {
  if (FINAL.has(a.status) || a.status === 'rejected') return;
  a.status = status; a.endReason = reason || ''; a.submittedAt = now();
  speedCheck(a); grade(a); a.cert = signCert(a); saveA(a, true); LIVE.delete(a.id); queueCode(a);
  const ex = E.get(a.examId), u = U.get(a.studentId);
  bcast('done', ex, { id: a.id, status, reason: a.endReason });
  audit(ctx || null, `Attempt ${status}: ${u ? u.name : a.studentId} — ${ex ? ex.title : ''}${reason ? ' (' + reason + ')' : ''}`);
}
function paper(a, ex) {
  const langs = RUNNER.info().languages;
  return aQs(a, ex).map(q => {
    const o = { id: q.id, type: q.type, text: q.text, marks: q.marks, section: q.section || '' };
    if (q.type === 'mcq' || q.type === 'msq' || q.type === 'tf') o.options = (a.optOrder[q.id] || q.options.map((_, i) => i)).map(i => ({ i, t: q.options[i] }));
    if (q.type === 'msq') o.pick = q.answers.length;
    if (q.type === 'num') o.unit = q.unit || '';
    if (q.type === 'code') { o.lang = q.lang; o.langLabel = langs[q.lang] || q.lang; o.starter = q.starter || ''; o.timeLimit = q.timeLimit; o.samples = q.tests.filter(t => !t.hidden).map(t => ({ input: t.input, output: t.output })); o.hiddenCount = q.tests.filter(t => t.hidden).length; }
    return o;
  });
}
const released = (a, ex) => FINAL.has(a.status) && !a.codePending && (ex.release !== 'after-review' || !!a.review);
function resultFor(a, ex) { if (!released(a, ex)) return { pending: true, pendingWhy: a.codePending ? 'Your programs are being compiled and tested.' : 'Marks are released after review.' }; return { score: a.score, max: a.max, pct: a.pct, passPct: ex.passPct, cert: a.cert, verdict: a.review ? a.review.verdict : null }; }
function state(a) {
  const ex = E.get(a.examId);
  const st = { id: a.id, status: a.status, now: now(), deadline: a.deadline || 0, tabsUsed: countTabs(a), camMisses: camCount(a), camLimit: ex.camera ? camLimit(ex) : null, integrity: integ(a.violations), endReason: a.endReason || '',
    rules: { camAction: ex.camAction || 'submit', screen: !!ex.screen, roomScan: ex.roomScan || 'none', title: ex.title, maxTabs: ex.maxTabs, onExceed: ex.onExceed, camera: ex.camera, mic: ex.mic, fullscreen: ex.fullscreen, negative: ex.negative, showAnswers: ex.showAnswers } };
  if (a.status === 'in-progress') { st.paper = paper(a, ex); st.answers = a.answers; st.flags = a.flags; }
  if (FINAL.has(a.status)) Object.assign(st, resultFor(a, ex));
  return st;
}
function summary(a) {
  const ex = E.get(a.examId), u = U.get(a.studentId) || {};
  return { id: a.id, examId: a.examId, exam: ex ? ex.title : '', name: u.name, username: u.username, status: a.status, deadline: a.deadline || 0, integrity: integ(a.violations), tabs: countTabs(a), maxTabs: ex ? ex.maxTabs : 0,
    answered: Object.values(a.answers || {}).filter(v => v !== '' && v != null).length, total: (a.order || []).length || (ex ? qCountOf(ex) : 0),
    last: a.lastEvent || '', alert: !!(a.alertAt && now() - a.alertAt < 20e3), ready: a.preflight ? a.preflight.score : null, hand: a.hand || null, scans: (a.scans || []).length, scanPending: !!(a.scanReq && !a.scanReq.done && !a.scanReq.failed), watched: a.watchUntil > now(), screenOn: a.screenOn !== false && !!(E.get(a.examId) || {}).screen, online: now() - (a.lastHb || 0) < 15e3, checkinSnap: a.checkinSnap || null, ip: a.ip, cam: a.cam !== false };
}

/* ------------------------------------------------------------------ live state + server-sent events */
const LIVE = new Map(); // attemptId -> { frame, ts }
const streams = new Set();
function canSeeExam(user, ex) { return !!ex && !!user.cid && ex.cid === user.cid && (user.role === 'admin' || ex.examinerId === user.id || (ex.proctors || []).includes(user.id)); }
function swrite(c, ev, data) { try { c.res.write(`event: ${ev}\ndata: ${JSON.stringify(data)}\n\n`); } catch { } }
function bcast(ev, ex, data) { for (const c of streams) if (canSeeExam(c.user, ex) && can(c.user, 'monitor')) swrite(c, ev, data); }
setInterval(() => { for (const c of streams) { try { c.res.write(': ping\n\n'); } catch { } } }, 20e3).unref();

/* sweeper: server-side clock is the authority */
setInterval(() => {
  const t = now();
  for (const a of A.values()) {
    if (a.status !== 'in-progress') continue;
    if (t > a.deadline + CFG.grace) { finalize(a, 'submitted', 'Time up (server clock)'); continue; }
    if (a.scanReq && !a.scanReq.done && !a.scanReq.failed && t - a.scanReq.t > 150e3) { a.scanReq.failed = true; addViol(a, 'scanfail', 'Room scan was requested but not completed within 2½ minutes'); saveA(a); bcast('viol', E.get(a.examId), { id: a.id, type: 'scanfail', label: LABEL.scanfail, name: (U.get(a.studentId) || {}).name, detail: 'Not completed', t }); }
    if (a.lastHb && t - a.lastHb > 45e3 && !a.offline) { a.offline = t; addViol(a, 'offline', 'No signal from the exam window for 45 s'); saveA(a); bcast('viol', E.get(a.examId), { id: a.id, type: 'offline', label: LABEL.offline, name: (U.get(a.studentId) || {}).name, detail: 'No signal for 45 s', t }); }
  }
  for (const [k, s] of S) if (t - s.last > CFG.idle || t - s.created > CFG.abs) killSession(s);
  for (const [k, tk] of TICKETS) if (tk.exp < t) TICKETS.delete(k);
  for (const [k, p] of PRACTICE) if (t - p.t > 3600e3) PRACTICE.delete(k);
}, 5000).unref();

/* ------------------------------------------------------------------ HTTP helpers */
const COOKIE = CFG.secure ? '__Host-px' : 'px';
function E_(status, msg, extra) { const e = new Error(msg); e.status = status; e.msg = msg; e.extra = extra; return e; }
const fail = E_;
function secHeaders(res, isHttps) {
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; style-src-elem 'self' https://fonts.googleapis.com; style-src-attr 'unsafe-inline'; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'");
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(self), microphone=(self), fullscreen=(self), display-capture=(self), geolocation=(), payment=(), usb=(), clipboard-read=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (isHttps) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
}
function send(res, status, obj) { if (res.headersSent) return; const b = JSON.stringify(obj); res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(b) }); res.end(b); }
function clientIp(req) { let ip = req.socket.remoteAddress || ''; if (CFG.trustProxy && req.headers['x-forwarded-for']) { const l = String(req.headers['x-forwarded-for']).split(','); ip = l[l.length - 1].trim(); } /* last hop = added by our own proxy; earlier hops can be forged by the client */ return ip.replace(/^::ffff:/, ''); }
function cookies(req) { const o = {}; for (const p of String(req.headers.cookie || '').split(';')) { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = p.slice(i + 1).trim(); } return o; }
function setCookie(res, val, maxAge) { res.setHeader('Set-Cookie', `${COOKIE}=${val}; Path=/; HttpOnly; SameSite=Strict${CFG.secure ? '; Secure' : ''}; Max-Age=${maxAge}`); }
function readJson(req, max) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { if (size < 0) return; size += c.length; if (size > max) { size = -1; req.pause(); reject(fail(413, 'Request too large.')); } else chunks.push(c); });
    req.on('end', () => { if (size < 0) return; if (!size) return resolve({}); try { const o = JSON.parse(Buffer.concat(chunks).toString('utf8')); if (!o || typeof o !== 'object' || Array.isArray(o)) return reject(fail(400, 'Bad JSON')); resolve(o); } catch { reject(fail(400, 'Bad JSON')); } });
    req.on('error', reject);
  });
}
const buckets = new Map();
function limit(key, max, win) { const t = now(); let b = buckets.get(key); if (!b || t > b.reset) { b = { n: 0, reset: t + win }; buckets.set(key, b); } return ++b.n <= max; }
setInterval(() => { const t = now(); for (const [k, b] of buckets) if (t > b.reset) buckets.delete(k); }, 60e3).unref();
const str = (v, max = 200) => (typeof v === 'string' ? v : v == null ? '' : String(v)).slice(0, max);
const int = (v, lo, hi, d = lo) => { const n = Math.round(Number(v)); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d; };
const num = (v, lo, hi, d = lo) => { const n = Number(v); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d; };
const JPEG = /^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/;
const okJpeg = (s, max = 90000) => typeof s === 'string' && s.length <= max && JPEG.test(s);

/* ------------------------------------------------------------------ sessions */
const TICKETS = new Map();
function killSession(s) { S.delete(s.id); Q.dS.run(s.id); for (const c of streams) if (c.sid === s.id) { try { c.res.end(); } catch { } streams.delete(c); } }
function startSession(ctx, user) {
  if (user.role === 'student') for (const s of [...S.values()]) if (s.uid === user.id) { killSession(s); audit({ ip: ctx.ip, actor: user.name, role: user.role }, 'Older session closed: students may hold one session at a time'); }
  const tok = crypto.randomBytes(32).toString('base64url');
  const s = { id: sha(tok), uid: user.id, csrf: crypto.randomBytes(24).toString('base64url'), created: now(), last: now(), ip: ctx.ip, ua: sha(ctx.req.headers['user-agent'] || ''), stepup: 0, imp: null, view: '' };
  S.set(s.id, s); saveS(s); setCookie(ctx.res, tok, Math.floor(CFG.abs / 1000));
  audit({ ip: ctx.ip, actor: user.name, role: user.role, cid: user.cid }, 'Signed in with password + authenticator');
  return { user: pub(user), csrf: s.csrf, mustChange: !!user.mustChange };
}
function authn(ctx) {
  const tok = cookies(ctx.req)[COOKIE]; if (!tok || tok.length > 100) throw fail(401, 'Please sign in.');
  const s = S.get(sha(tok)); if (!s) throw fail(401, 'Your session has ended. Please sign in again.');
  const t = now();
  if (t - s.last > CFG.idle || t - s.created > CFG.abs) { killSession(s); throw fail(401, 'Your session timed out. Please sign in again.'); }
  if (!safeEq(s.ua, sha(ctx.req.headers['user-agent'] || ''))) { killSession(s); audit({ ip: ctx.ip }, 'Session rejected: browser fingerprint changed (possible stolen cookie)'); throw fail(401, 'Your session has ended. Please sign in again.'); }
  const user = U.get(s.uid); if (!user || !user.active) { killSession(s); throw fail(401, 'Account unavailable.'); }
  if (user.cid) { const col = C.get(user.cid); if (!col || col.status === 'suspended') { killSession(s); throw fail(403, 'Access for your college is suspended. Contact the platform administrator.'); } }
  s.last = t; s.ip = ctx.ip; if (t - (s.saved || 0) > 30e3) { s.saved = t; saveS(s); }
  ctx.sess = s; ctx.user = user; ctx.real = null; ctx.superUser = null;
  if (user.role === 'super' && s.cid) { if (C.get(s.cid)) { ctx.superUser = user; ctx.user = { ...user, role: 'admin', cid: s.cid, _eph: user.id }; } else s.cid = null; }
  if (s.imp) { const iu = U.get(s.imp); if (iu && ctx.user.role === 'admin' && iu.cid === ctx.user.cid && iu.role !== 'super') { ctx.real = ctx.user; ctx.user = iu; } else s.imp = null; }
}
function pub(u) { return { perms: u.role === 'examiner' ? (u.perms || {}) : undefined, id: u.id, cid: u.cid || null, email: u.email || '', phone: u.phone || '', username: u.username, name: u.name, role: u.role, dept: u.dept || '', year: u.year || null, sem: u.sem || null, extra: u.extra || 0, active: !!u.active, enrolled: !!u.totp, locked: (u.lockedUntil || 0) > now(), mustChange: !!u.mustChange, lastLogin: u.lastLogin || 0 }; }

/* ------------------------------------------------------------------ router */
const routes = [];
function route(m, p, o, fn) { routes.push({ m, re: new RegExp('^' + p.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$'), o, fn }); }
async function api(req, res, url, ip) {
  const m = req.method, p = url.pathname;
  for (const r of routes) {
    if (r.m !== m) continue; const mt = p.match(r.re); if (!mt) continue;
    const ctx = { req, res, ip, q: url.searchParams, params: mt.groups || {}, body: {} };
    if (m !== 'GET') {
      const origin = req.headers.origin;
      if (origin) { let ok = false; try { ok = new URL(origin).host === req.headers.host; } catch { } if (!ok) throw fail(403, 'Cross-site request refused.'); }
      if (!String(req.headers['content-type'] || '').startsWith('application/json')) throw fail(415, 'JSON only.');
      ctx.body = await readJson(req, r.o.max || 32e3);
    }
    if (r.o.auth !== false) {
      authn(ctx);
      if (m !== 'GET' && !safeEq(req.headers['x-csrf'] || '', ctx.sess.csrf)) throw fail(403, 'Security token missing. Reload the page.');
      if (!limit('s:' + ctx.sess.id, 400, 60e3)) throw fail(429, 'Slow down.');
      if ((ctx.real || ctx.user).mustChange && !r.o.must) throw fail(423, 'Set a new password first.', { mustChange: true });
      if (ctx.real && m !== 'GET' && !r.o.imp) throw fail(403, 'Read-only while viewing another account.');
      if (r.o.sup) { if (!(ctx.superUser || ctx.user.role === 'super')) throw fail(403, 'Only the platform administrator can do this.'); }
      else if (r.o.roles && !r.o.roles.includes(ctx.user.role)) throw fail(403, ctx.user.role === 'super' ? 'Open a college first (Colleges → Manage).' : 'Not allowed for your role.');
      if (r.o.perm && !can(ctx.user, r.o.perm)) denied(ctx, r.o.perm, r.o.what);
      if (r.o.stepup && !(ctx.sess.stepup > now())) throw fail(403, 'Confirm with your authenticator code.', { stepup: true });
    }
    const out = await r.fn(ctx);
    if (out !== undefined) send(res, 200, out);
    return;
  }
  throw fail(404, 'Not found.');
}
const STAFF = ['admin', 'examiner'];
function denied(ctx, perm, what) {
  const who = ctx.real || ctx.user;
  if (perm === 'download') { alertAdmins('download', 'high', `${who.name} tried to download ${what || 'data'} without permission`, ctx); audit(ctx, `BLOCKED download of ${what || 'data'} (no permission)`); throw fail(403, 'Downloads are restricted to the admin. The admin has been notified of this attempt.', { denied: perm }); }
  alertAdmins('denied', 'low', `${who.name} tried an action they are not allowed: ${PERMS[perm] || perm}`, ctx); audit(ctx, `Denied: ${PERMS[perm] || perm}`);
  throw fail(403, 'Your admin has not given you permission for this.', { denied: perm });
}

/* ------------------------------------------------------------------ routes: public + auth */
function brandOf(c) { return c ? { id: c.id, code: c.code, name: c.name, short: c.short || '', logo: c.logo || '', website: c.website || '', city: c.city || '', state: c.state || '', tagline: c.tagline || '', color: c.color || '', status: c.status } : null; }
route('GET', '/api/config', { auth: false }, ctx => {
  const code = str(ctx.q.get('college'), 20); const c = collegeByCode(code);
  const active = [...C.values()].filter(x => x.status !== 'suspended');
  return { org: CFG.org, demo: CFG.demo, multi: active.length > 1, brand: brandOf(c || (active.length === 1 ? active[0] : null)), unknownCollege: !!code && !c };
});

route('POST', '/api/login', { auth: false }, async ctx => {
  const un = str(ctx.body.username, 64).trim().toLowerCase(), pw = str(ctx.body.password, 128), code = str(ctx.body.college, 20).trim().toUpperCase();
  /* exam halls share one public IP, so the per-network limit is generous; the per-account limit is strict */
  if (!limit('login:' + ctx.ip, CFG.loginPerIp, 60e3)) throw fail(429, 'Too many sign-in attempts from this network. Wait a minute.');
  if (!limit('loginu:' + code + '/' + un, 10, 60e3)) throw fail(429, 'Too many sign-in attempts for this account. Wait a minute.');
  /* the college code picks the college; the platform owner signs in without one */
  let col = code ? collegeByCode(code) : null, user = null;
  if (code) user = col ? userIn(col.id, un) : null;
  else { user = userIn(null, un); if (!user) { const act = [...C.values()].filter(c => c.status !== 'suspended'); if (act.length === 1) { col = act[0]; user = userIn(col.id, un); } } }
  if (user && (user.lockedUntil || 0) > now()) { audit({ ip: ctx.ip, actor: un }, 'Sign-in refused: account locked'); throw fail(423, 'This account is locked after repeated failures. Try later or ask the admin to unlock it.'); }
  const ok = await checkPw(pw, user ? user.pass : DUMMY);
  if (!user || !ok || !user.active) {
    if (user) { user.failed = (user.failed || 0) + 1; if (user.failed % 5 === 0) { user.lockedUntil = now() + 15 * MIN * Math.min(8, 2 ** (user.failed / 5 - 1)); audit({ ip: ctx.ip, actor: un }, `Account locked after ${user.failed} failures`); } saveU(user); }
    audit({ ip: ctx.ip, actor: (code ? code + '/' : '') + (un || '(blank)'), cid: user && user.cid }, 'Failed sign-in');
    throw fail(401, !code && [...C.values()].length > 1 && !user ? 'Username or password is wrong. Did you enter your college code?' : 'Username or password is wrong.');
  }
  if (user.cid && (C.get(user.cid) || {}).status === 'suspended') { audit({ ip: ctx.ip, actor: un, cid: user.cid }, 'Sign-in refused: college suspended'); throw fail(403, 'Access for your college is suspended. Contact the platform administrator.'); }
  if (user.role === 'student') {
    const busy = [...A.values()].find(a => a.studentId === user.id && a.status === 'in-progress' && now() - (a.lastHb || 0) < 30e3);
    if (busy) { const v = addViol(busy, 'device', 'Someone tried to sign in to this account from another device during the exam'); saveA(busy, true); liveEvent(busy, v); audit({ ip: ctx.ip, actor: user.name, role: user.role }, 'Sign-in blocked: exam in progress on another device'); throw fail(409, 'Your exam is open on another device. Use that device, or wait 30 seconds after closing it.'); }
  }
  const ticket = rid('t_', 24); const tk = { uid: user.id, exp: now() + 5 * MIN, tries: 0 };
  if (!user.totp) tk.enroll = b32enc(crypto.randomBytes(20));
  TICKETS.set(ticket, tk);
  if (!user.totp) return { next: 'enroll', ticket, secret: tk.enroll, uri: `otpauth://totp/${encodeURIComponent(orgName(user.cid) + ':' + user.username)}?secret=${tk.enroll}&issuer=${encodeURIComponent(orgName(user.cid))}&algorithm=SHA1&digits=6&period=30` };
  return { next: 'totp', ticket };
});
function takeTicket(ctx) { const k = str(ctx.body.ticket, 80); const tk = TICKETS.get(k); if (!tk || tk.exp < now()) throw fail(401, 'Sign-in expired. Start again.'); return [k, tk]; }
function codeFail(k, tk, user, ctx) { tk.tries++; user.failed = (user.failed || 0) + 1; if (user.failed % 5 === 0) user.lockedUntil = now() + 15 * MIN; saveU(user); audit({ ip: ctx.ip, actor: user.username }, 'Wrong authenticator code'); if (tk.tries >= 5) { TICKETS.delete(k); throw fail(401, 'Too many wrong codes. Start again.'); } throw fail(401, 'That code did not match. Codes change every 30 seconds.'); }
route('POST', '/api/login/totp', { auth: false }, async ctx => {
  const [k, tk] = takeTicket(ctx); const user = U.get(tk.uid); if (tk.enroll) throw fail(400, 'Enrolment required.');
  const st = verifyTotp(unseal(user.totp), str(ctx.body.code, 8).replace(/\D/g, ''), user.totpStep);
  if (!st) codeFail(k, tk, user, ctx);
  TICKETS.delete(k); user.totpStep = st; user.failed = 0; user.lockedUntil = 0; user.lastLogin = now(); saveU(user);
  return startSession(ctx, user);
});
route('POST', '/api/login/enroll', { auth: false }, async ctx => {
  const [k, tk] = takeTicket(ctx); const user = U.get(tk.uid); if (!tk.enroll) throw fail(400, 'Already enrolled.');
  const st = verifyTotp(tk.enroll, str(ctx.body.code, 8).replace(/\D/g, ''), 0);
  if (!st) codeFail(k, tk, user, ctx);
  TICKETS.delete(k); user.totp = seal(tk.enroll); user.totpStep = st; user.failed = 0; user.lastLogin = now(); saveU(user);
  audit({ ip: ctx.ip, actor: user.name, role: user.role }, 'Enrolled authenticator app');
  return startSession(ctx, user);
});
/* Demo only: shows the current code so people can try the app without a phone. Never enabled unless DEMO_MODE=1. */
route('GET', '/api/demo/totp', { auth: false }, ctx => {
  if (!CFG.demo) throw fail(404, 'Not found.');
  let secret, last = 0;
  const tk = TICKETS.get(str(ctx.q.get('ticket'), 80));
  if (tk) { const u = U.get(tk.uid); secret = tk.enroll || unseal(u.totp); last = tk.enroll ? 0 : u.totpStep; }
  else { try { authn(ctx); const u = ctx.real || ctx.user; secret = unseal(u.totp); last = u.totpStep; } catch { throw fail(404, 'Not found.'); } }
  const st = Math.floor(now() / 30000); const step = st > (last || 0) ? st : st + 1;
  return { code: totpAt(secret, step), validFor: step === st ? 30 - Math.floor(now() / 1000) % 30 : 30 + 30 - Math.floor(now() / 1000) % 30 };
});
route('GET', '/api/verify', { auth: false }, ctx => {
  if (!limit('verify:' + ctx.ip, 20, 60e3)) throw fail(429, 'Too many checks. Wait a minute.');
  const code = str(ctx.q.get('code'), 40).toUpperCase().replace(/[^A-Z2-7]/g, '').match(/.{1,5}/g); const c = code ? code.join('-') : '';
  const row = c && Q.aByCert.get(c); const a = row && A.get(row.id);
  if (!a) return { valid: false };
  const ex = E.get(a.examId), u = U.get(a.studentId);
  const ok = safeEq(signCert(a), a.cert);
  return { valid: ok, tampered: !ok, name: u ? u.name : '', exam: ex ? ex.title : '', date: a.submittedAt, score: a.score, max: a.max, pct: a.pct, status: a.status, verdict: a.review ? a.review.verdict : 'not reviewed', integrity: a.integrity };
});

route('GET', '/api/me', { must: true, imp: true }, ctx => ({ perms: perms(ctx.user), user: pub(ctx.user), real: ctx.real ? pub(ctx.real) : null, college: brandOf(C.get(ctx.user.cid)), platform: !!(ctx.superUser || ctx.user.role === 'super'), acting: !!ctx.superUser, csrf: ctx.sess.csrf, mustChange: !!(ctx.real || ctx.user).mustChange, demo: CFG.demo, org: CFG.org }));
route('POST', '/api/logout', { must: true, imp: true }, ctx => { audit(ctx, 'Signed out'); killSession(ctx.sess); setCookie(ctx.res, '', 0); return { ok: true }; });
route('POST', '/api/logout-all', { must: true }, ctx => { const me = ctx.user; for (const s of [...S.values()]) if (s.uid === me.id) killSession(s); audit(ctx, 'Signed out of every device'); setCookie(ctx.res, '', 0); return { ok: true }; });
route('GET', '/api/sessions', { must: true }, ctx => ({ sessions: [...S.values()].filter(s => s.uid === ctx.user.id).map(s => ({ current: s.id === ctx.sess.id, created: s.created, last: s.last, ip: s.ip })) }));
route('POST', '/api/password', { must: true }, async ctx => {
  const u = ctx.user;
  if (!await checkPw(str(ctx.body.old, 128), u.pass)) { audit(ctx, 'Password change refused: wrong current password'); throw fail(400, 'Current password is wrong.'); }
  const nw = str(ctx.body.new, 200); const bad = pwPolicy(nw, u.username); if (bad) throw fail(400, bad);
  if (await checkPw(nw, u.pass)) throw fail(400, 'Choose a password you have not used here.');
  u.pass = await hashPw(nw); u.mustChange = false; saveU(u);
  for (const s of [...S.values()]) if (s.uid === u.id && s.id !== ctx.sess.id) killSession(s);
  audit(ctx, 'Changed password (other sessions signed out)');
  return { ok: true };
});
route('POST', '/api/stepup', { imp: true }, ctx => {
  const u = ctx.real || ctx.user;
  if (!limit('stepup:' + u.id, 6, 5 * MIN)) throw fail(429, 'Too many tries. Wait a few minutes.');
  const st = verifyTotp(unseal(u.totp), str(ctx.body.code, 8).replace(/\D/g, ''), u.totpStep);
  if (!st) { audit(ctx, 'Step-up verification failed'); throw fail(401, 'That code did not match.'); }
  u.totpStep = st; saveU(u); ctx.sess.stepup = now() + 5 * MIN; saveS(ctx.sess); audit(ctx, 'Confirmed identity for a sensitive action');
  return { ok: true, until: ctx.sess.stepup };
});
route('POST', '/api/presence', { imp: true }, ctx => { ctx.sess.view = str(ctx.body.view, 30); return { ok: true }; });

/* ------------------------------------------------------------------ routes: data */
function pubExamStudent(e) { return { id: e.id, title: e.title, subject: e.subject, code: e.code, year: e.year, sem: e.sem, start: e.start, window: e.window, duration: e.duration, maxTabs: e.maxTabs, onExceed: e.onExceed, camera: e.camera, mic: e.mic, fullscreen: e.fullscreen, negative: e.negative, passPct: e.passPct, qCount: qCountOf(e), hasCode: !!e.accessCode, requireAdmit: !!e.requireAdmit, release: e.release, screen: !!e.screen, roomScan: e.roomScan || 'none', camWarnings: camLimit(e), camAction: e.camAction || 'submit', practice: e.practice !== false }; }
function pubAttemptStaff(a) { return { id: a.id, examId: a.examId, studentId: a.studentId, status: a.status, startedAt: a.startedAt || a.created, submittedAt: a.submittedAt || 0, score: a.score || 0, max: a.max || 0, pct: a.pct || 0, integrity: integ(a.violations), tabs: countTabs(a), answers: a.answers, auto: a.auto || {}, order: a.order || [], times: a.times || {}, violations: a.violations, review: a.review || null, endReason: a.endReason || '', cert: a.cert || '', preflight: a.preflight || null, match: a.match || {}, qmarks: a.qmarks || {}, codeRes: a.codeRes || {}, codePending: !!a.codePending, qs: a.qs || null }; }
function pubAttemptStudent(a) { const ex = E.get(a.examId); const o = { id: a.id, examId: a.examId, status: a.status, startedAt: a.startedAt || a.created, submittedAt: a.submittedAt || 0, integrity: integ(a.violations), endReason: a.endReason || '' }; if (ex && FINAL.has(a.status)) Object.assign(o, resultFor(a, ex)); return o; }
route('GET', '/api/data', { imp: true }, ctx => {
  const u = ctx.user;
  if (u.role === 'student') {
    return { me: pub(u), college: brandOf(C.get(u.cid)), exams: [...E.values()].filter(e => e.cid === u.cid && e.year === u.year).map(pubExamStudent), attempts: [...A.values()].filter(a => a.studentId === u.id && a.status !== 'rejected').map(pubAttemptStudent), now: now() };
  }
  if (u.role === 'super') return { me: pub(u), platform: platformStats(), now: now() };
  const exams = [...E.values()].filter(e => canSeeExam(u, e));
  const ids = new Set(exams.map(e => e.id));
  const mayResults = can(u, 'review') || can(u, 'analytics') || can(u, 'monitor');
  const out = { me: pub(u), perms: perms(u), exams, attempts: mayResults ? [...A.values()].filter(a => ids.has(a.examId)).map(pubAttemptStaff) : [], now: now() };
  if (!can(u, 'evidence')) for (const a of out.attempts) delete a.times;
  out.users = [...U.values()].filter(x => x.cid === u.cid && (u.role === 'admin' || x.role !== 'admin')).map(pub);
  const col = C.get(u.cid) || {}; out.college = brandOf(col); out.subjects = col.subjects || []; out.bankCount = [...B.values()].filter(q => q.cid === u.cid).length;
  if (u.role === 'admin') out.online = [...S.values()].filter(s => now() - s.last < 60e3 && ((U.get(s.uid) || {}).cid === u.cid || s.cid === u.cid)).map(s => { const x = U.get(s.uid) || {}; return { name: x.name, role: x.role, view: s.view, imp: s.imp ? (U.get(s.imp) || {}).name : '', ip: s.ip }; });
  return out;
});

/* ------------------------------------------------------------------ routes: accounts (admin) */
route('POST', '/api/users', { roles: ['admin'] }, async ctx => {
  const b = ctx.body; const id = str(b.id, 40);
  const ex = id ? U.get(id) : null; if (id && !ex) throw fail(404, 'No such account.');
  const username = ex ? ex.username : str(b.username, 32).trim().toLowerCase();
  if (!/^[a-z0-9._-]{3,32}$/.test(username)) throw fail(400, 'Username: 3–32 lowercase letters, digits, dot, dash or underscore.');
  if (ex && (ex.cid !== ctx.user.cid || ex.role === 'super')) throw fail(404, 'No such account.');
  if (!ex && userIn(ctx.user.cid, username)) throw fail(409, 'That username is taken in this college.');
  const colLim = C.get(ctx.user.cid) || {}; if (!ex && b.role === 'student' && colLim.maxStudents && [...U.values()].filter(x => x.cid === ctx.user.cid && x.role === 'student').length >= colLim.maxStudents) throw fail(403, `This college's plan allows ${colLim.maxStudents} students. Ask the platform administrator to raise the limit.`);
  const role = ['student', 'examiner', 'admin'].includes(b.role) ? b.role : 'student';
  if (ex && ex.id === ctx.user.id && role !== 'admin') throw fail(400, 'You cannot remove your own admin role.');
  const u = ex || { id: rid('u_', 9), cid: ctx.user.cid, username, active: true, created: now(), mustChange: true };
  Object.assign(u, { name: str(b.name, 80).trim() || username, role, dept: str(b.dept, 60), extra: int(b.extra, 0, 100, 0), email: str(b.email, 120).trim(), phone: str(b.phone, 20).trim() });
  if (role === 'student') { u.year = int(b.year, 1, 6, 1); u.sem = int(b.sem, 1, 12, 1); } else { delete u.year; delete u.sem; }
  if (b.password) { const bad = pwPolicy(b.password, username); if (bad) throw fail(400, bad); u.pass = await hashPw(b.password); u.mustChange = true; for (const s of [...S.values()]) if (s.uid === u.id) killSession(s); }
  if (!u.pass) throw fail(400, 'Set a starting password.');
  saveU(u); audit(ctx, `${ex ? 'Updated' : 'Created'} account ${u.name} (${u.username}, ${u.role})${b.password ? ' with a new temporary password' : ''}`);
  return { user: pub(u) };
});
function target(ctx) { const u = U.get(ctx.params.id); if (!u || u.role === 'super' || u.cid !== ctx.user.cid) throw fail(404, 'No such account.'); return u; }
route('POST', '/api/users/:id/active', { roles: ['admin'] }, ctx => { const u = target(ctx); if (u.id === ctx.user.id) throw fail(400, 'You cannot disable yourself.'); u.active = !!ctx.body.active; saveU(u); if (!u.active) for (const s of [...S.values()]) if (s.uid === u.id) killSession(s); audit(ctx, `${u.active ? 'Enabled' : 'Disabled'} ${u.name}`); return { user: pub(u) }; });
route('POST', '/api/users/:id/unlock', { roles: ['admin'] }, ctx => { const u = target(ctx); u.lockedUntil = 0; u.failed = 0; saveU(u); audit(ctx, `Unlocked ${u.name}`); return { user: pub(u) }; });
route('POST', '/api/users/:id/revoke', { roles: ['admin'] }, ctx => { const u = target(ctx); let n = 0; for (const s of [...S.values()]) if (s.uid === u.id) { killSession(s); n++; } audit(ctx, `Signed ${u.name} out of ${n} session(s)`); return { ok: true, n }; });
route('POST', '/api/users/:id/reset2fa', { roles: ['admin'], stepup: true }, ctx => { const u = target(ctx); u.totp = null; u.totpStep = 0; saveU(u); for (const s of [...S.values()]) if (s.uid === u.id && s.id !== ctx.sess.id) killSession(s); audit(ctx, `Reset authenticator for ${u.name} — they enrol again at next sign-in`); return { user: pub(u) }; });
route('POST', '/api/impersonate/:id', { roles: ['admin'], stepup: true }, ctx => { const u = target(ctx); if (u.id === ctx.user.id) throw fail(400, 'That is you.'); ctx.sess.imp = u.id; saveS(ctx.sess); audit(ctx, `Opened ${u.name}'s account (read-only)`); return { ok: true }; });
route('POST', '/api/impersonate-stop', { imp: true }, ctx => { if (ctx.real) audit(ctx, `Closed ${ctx.user.name}'s account`); ctx.sess.imp = null; saveS(ctx.sess); return { ok: true }; });
route('GET', '/api/audit', { roles: ['admin', 'super'] }, ctx => { const n = int(ctx.q.get('limit'), 1, 2000, 300); return { rows: ctx.user.role === 'super' ? Q.lAud.all(n) : Q.lAudC.all(ctx.user.cid, n) }; });
route('GET', '/api/audit/verify', { roles: ['admin', 'super'] }, ctx => { const r = verifyAudit(); audit(ctx, `Verified audit chain: ${r.ok ? 'intact' : 'BROKEN at entry ' + r.brokenAt} (${r.count} entries)`); return r; });

/* ------------------------------------------------------------------ routes: exams (admin) */
const QTYPES = ['mcq', 'msq', 'tf', 'num', 'fill', 'short', 'code'];
function cleanQuestion(q, i) {
  const type = QTYPES.includes(q.type) ? q.type : 'mcq'; const n = `Question ${(i ?? 0) + 1}`;
  const o = { id: /^q[\w-]{4,30}$/.test(q.id || '') ? q.id : rid('q', 8), type, text: str(q.text, 4000).trim(), marks: num(q.marks, 0, 100, 1), section: str(q.section, 60).trim() };
  if (!o.text) throw fail(400, `${n} needs text.`);
  const bl = str(q.bloom, 4).toUpperCase(); if (/^L[1-6]$/.test(bl)) o.bloom = bl;
  const co = str(q.co, 6).toUpperCase(); if (/^CO\d{1,2}$/.test(co)) o.co = co;
  const po = (Array.isArray(q.po) ? q.po : String(q.po || '').split(/[,\s]+/)).map(x => str(x, 6).toUpperCase()).filter(x => /^(PO|PSO)\d{1,2}$/.test(x)); if (po.length) o.po = [...new Set(po)].slice(0, 15);
  if (['Easy', 'Medium', 'Hard'].includes(q.difficulty)) o.difficulty = q.difficulty;
  const tp = str(q.topic, 80).trim(); if (tp) o.topic = tp;
  if (type === 'mcq' || type === 'msq') {
    o.options = (Array.isArray(q.options) ? q.options : []).slice(0, 8).map(x => str(x, 500).trim()); if (o.options.length < 2 || o.options.some(x => !x)) throw fail(400, `${n} needs at least two filled options.`);
    if (type === 'mcq') o.answer = int(q.answer, 0, o.options.length - 1, 0);
    else { o.answers = [...new Set((Array.isArray(q.answers) ? q.answers : []).map(Number).filter(x => Number.isInteger(x) && x >= 0 && x < o.options.length))].sort(); if (!o.answers.length) throw fail(400, `${n}: tick at least one correct option.`); }
  } else if (type === 'tf') { o.options = ['True', 'False']; o.answer = q.answer === 1 || q.answer === '1' || q.answer === false ? 1 : 0; }
  else if (type === 'num') { o.answer = Number(q.answer); if (!Number.isFinite(o.answer)) throw fail(400, `${n} needs a numeric answer.`); o.tol = num(q.tol, 0, 1e9, 0); o.unit = str(q.unit, 20).trim(); }
  else if (type === 'fill') { o.accepted = (Array.isArray(q.accepted) ? q.accepted : String(q.accepted || '').split('|')).map(x => str(x, 200).trim()).filter(Boolean).slice(0, 20); if (!o.accepted.length) throw fail(400, `${n} needs at least one accepted answer.`); o.cs = !!q.cs; }
  else if (type === 'short') { o.keywords = (Array.isArray(q.keywords) ? q.keywords : []).slice(0, 20).map(x => str(x, 40).trim()).filter(Boolean); o.model = str(q.model, 6000).trim(); }
  else if (type === 'code') {
    o.lang = str(q.lang, 20); if (!RUNNER.info().languages[o.lang]) throw fail(400, `${n}: choose a programming language this server supports.`);
    o.starter = str(q.starter, 20000); o.model = str(q.model, 50000); o.timeLimit = num(q.timeLimit, 1, 10, 2);
    o.tests = (Array.isArray(q.tests) ? q.tests : []).slice(0, 25).map(t => ({ input: str(t.input, 10000), output: str(t.output, 10000), hidden: !!t.hidden }));
    if (!o.tests.length) throw fail(400, `${n} needs at least one test case.`);
    if (!o.tests.some(t => !t.hidden)) throw fail(400, `${n}: make at least one test visible so students can try their program.`);
  }
  return o;
}
route('POST', '/api/exams', { roles: STAFF, perm: 'schedule', max: 400e3 }, ctx => {
  const b = ctx.body; const prev = b.id ? E.get(str(b.id, 40)) : null; if (b.id && (!prev || !canSeeExam(ctx.user, prev))) throw fail(404, 'No such exam.');
  if (ctx.user.role !== 'admin') { if (prev && prev.examinerId !== ctx.user.id) throw fail(403, 'You can only edit your own exams.'); b.examinerId = ctx.user.id; }
  if (prev && A.size && [...A.values()].some(a => a.examId === prev.id && a.status === 'in-progress')) {
    const changedQs = JSON.stringify(prev.questions) !== JSON.stringify((b.questions || []).map((q, i) => cleanQuestion(q, i)));
    if (changedQs || JSON.stringify(prev.draw || []) !== JSON.stringify(cleanDraw(b.draw, ctx.user.cid))) throw fail(409, 'Candidates are sitting this exam — questions cannot change now.');
  }
  const examiner = U.get(str(b.examinerId, 40)); if (!examiner || examiner.role !== 'examiner' || examiner.cid !== ctx.user.cid) throw fail(400, 'Choose an examiner.');
  const start = Number(b.start); if (!Number.isFinite(start)) throw fail(400, 'Set an opening time.');
  const questions = (Array.isArray(b.questions) ? b.questions : []).slice(0, 300).map((q, i) => cleanQuestion(q, i));
  const draw = cleanDraw(b.draw, ctx.user.cid);
  if (!questions.length && !draw.length) throw fail(400, 'Add at least one question, or a rule that draws questions from the bank.');
  const avail = drawCheck(draw, ctx.user.cid); const shortR = avail.find(r => r.short); if (shortR) throw fail(400, `Bank rule ${shortR.n} asks for ${shortR.count} but only ${shortR.available} matching question(s) are in the bank.`);
  const e = Object.assign(prev || { id: rid('e_', 9), cid: ctx.user.cid, createdAt: now() }, {
    title: str(b.title, 120).trim(), subject: str(b.subject, 80), code: str(b.code, 20), year: int(b.year, 1, 6), sem: int(b.sem, 1, 12), start,
    duration: int(b.duration, 5, 600, 60), window: int(b.window, 5, 10080, 30), maxTabs: int(b.maxTabs, 0, 50, 3), onExceed: b.onExceed === 'flag' ? 'flag' : 'submit',
    camera: !!b.camera, mic: !!b.mic, fullscreen: !!b.fullscreen, negative: [0, .25, .5].includes(+b.negative) ? +b.negative : 0,
    passPct: int(b.passPct, 0, 100, 40), showAnswers: !!b.showAnswers, release: b.release === 'after-review' ? 'after-review' : 'instant',
    examinerId: examiner.id, pick: int(b.pick, 0, questions.length, 0), requireAdmit: !!b.requireAdmit,
    matchPct: int(b.matchPct, 10, 100, 80), codePct: int(b.codePct, 10, 100, 80), belowMatch: b.belowMatch === 'zero' ? 'zero' : 'partial',
    practice: b.practice !== false, camWarnings: int(b.camWarnings, 0, 20, 3), camAction: b.camAction === 'flag' ? 'flag' : 'submit',
    screen: !!b.screen, roomScan: b.roomScan === 'checkin' ? 'checkin' : 'none',
    proctors: (Array.isArray(b.proctors) ? b.proctors : []).map(x => str(x, 40)).filter(id => { const x = U.get(id); return x && x.role === 'examiner' && x.cid === ctx.user.cid && id !== examiner.id; }).slice(0, 20), draw, shuffle: b.shuffle !== false,
    accessCode: str(b.accessCode, 40).trim(), ipAllow: str(b.ipAllow, 500).split(/[\s,]+/).map(s => s.trim()).filter(Boolean).slice(0, 30), questions,
  });
  if (!e.title) throw fail(400, 'Give the exam a title.');
  saveE(e); audit(ctx, `${prev ? 'Updated' : 'Scheduled'} exam ${e.title} for ${new Date(e.start).toISOString()}`);
  return { exam: e };
});
route('POST', '/api/exams/:id/delete', { roles: ['admin'], stepup: true }, ctx => {
  const e = E.get(ctx.params.id); if (!canSeeExam(ctx.user, e)) throw fail(404, 'No such exam.');
  let n = 0; for (const a of [...A.values()]) if (a.examId === e.id) { Q.dSnapA.run(a.id); Q.dA.run(a.id); A.delete(a.id); LIVE.delete(a.id); dirty.delete(a.id); n++; }
  E.delete(e.id); Q.dE.run(e.id); audit(ctx, `Deleted exam ${e.title} and ${n} attempt(s)`); return { ok: true };
});
route('GET', '/api/exams/:id/collusion', { roles: STAFF, perm: 'collusion' }, ctx => {
  const ex = E.get(ctx.params.id); if (!canSeeExam(ctx.user, ex)) throw fail(404, 'No such exam.');
  return { pairs: collusion(ex) };
});
function collusion(ex) {
  const at = [...A.values()].filter(a => a.examId === ex.id && FINAL.has(a.status));
  const allQ = new Map(ex.questions.map(q => [q.id, q])); for (const a of at) for (const q of Object.values(a.qs || {})) allQ.set(q.id, q);
  const shortQs = [...allQ.values()].filter(q => q.type === 'short' || q.type === 'code'), mcq = [...allQ.values()].filter(q => q.type === 'mcq' || q.type === 'tf');
  const shingles = t => { const w = String(t || '').toLowerCase().replace(/[^a-z0-9\s]/g, ' ').split(/\s+/).filter(Boolean); const s = new Set(); for (let i = 0; i + 2 < w.length; i++) s.add(w[i] + ' ' + w[i + 1] + ' ' + w[i + 2]); return s; };
  const jac = (x, y) => { if (x.size < 8 || y.size < 8) return 0; /* answers under ~10 words are too short to prove copying */ let n = 0; for (const v of x) if (y.has(v)) n++; return n / (x.size + y.size - n); };
  const prep = at.map(a => ({ a, sh: Object.fromEntries(shortQs.map(q => [q.id, shingles(a.answers[q.id])])) }));
  const out = [];
  for (let i = 0; i < prep.length; i++) for (let j = i + 1; j < prep.length; j++) {
    const x = prep[i].a, y = prep[j].a; let sameWrong = 0, wx = 0, wy = 0, same = 0, both = 0;
    for (const q of mcq) { const p = x.answers[q.id], r = y.answers[q.id]; if (p == null || r == null) continue; both++; if (+p === +r) same++; const xw = +p !== q.answer, yw = +r !== q.answer; if (xw) wx++; if (yw) wy++; if (xw && yw && +p === +r) sameWrong++; }
    let txt = 0, txtQ = ''; for (const q of shortQs) { const s = jac(prep[i].sh[q.id], prep[j].sh[q.id]); if (s > txt) { txt = s; txtQ = q.text; } }
    const gap = Math.abs((x.submittedAt || 0) - (y.submittedAt || 0));
    const score = Math.round(Math.min(100, (sameWrong >= 3 ? sameWrong / Math.max(1, Math.min(wx, wy)) * 55 + Math.min(sameWrong, 6) * 5 : 0) + txt * 60 + (gap < 2 * MIN && (sameWrong >= 3 || txt > .4) ? 10 : 0)));
    if (score >= 30) out.push({ a: x.id, b: y.id, an: (U.get(x.studentId) || {}).name, bn: (U.get(y.studentId) || {}).name, sameWrong, wrongA: wx, wrongB: wy, sameAll: same, both, text: Math.round(txt * 100), txtQ, gapSec: Math.round(gap / 1000), score });
  }
  return out.sort((p, q) => q.score - p.score).slice(0, 30);
}
route('GET', '/api/export.csv', { roles: STAFF, perm: 'download', what: 'the results spreadsheet' }, ctx => {
  const f = k => str(ctx.q.get(k), 80);
  const rows = [['Student', 'Username', 'Exam', 'Subject', 'Year', 'Semester', 'Score', 'Max', 'Percent', 'Integrity', 'Tab switches', 'Status', 'Verdict', 'Certificate']];
  for (const a of A.values()) {
    const e = E.get(a.examId); if (!canSeeExam(ctx.user, e) || !FINAL.has(a.status)) continue;
    if ((f('subject') && e.subject !== f('subject')) || (f('year') && String(e.year) !== f('year')) || (f('sem') && String(e.sem) !== f('sem')) || (f('exam') && e.id !== f('exam'))) continue;
    const u = U.get(a.studentId) || {};
    rows.push([u.name, u.username, e.title, e.subject, e.year, e.sem, a.score, a.max, a.pct, integ(a.violations), countTabs(a), a.status, a.review ? a.review.verdict : 'pending', a.cert]);
  }
  /* neutralise spreadsheet formula injection */
  const cell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
  const csv = rows.map(r => r.map(cell).join(',')).join('\r\n');
  audit(ctx, `Exported ${rows.length - 1} results as CSV`);
  ctx.res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': 'attachment; filename="proctorx-results.csv"', 'Cache-Control': 'no-store' });
  ctx.res.end('﻿' + csv);
});

/* ------------------------------------------------------------------ routes: attempts (staff) */
function staffAttempt(ctx) { const a = A.get(ctx.params.id); const ex = a && E.get(a.examId); if (!a || !canSeeExam(ctx.user, ex)) throw fail(404, 'No such attempt.'); return [a, ex]; }
route('GET', '/api/attempts/:id', { imp: true }, ctx => {
  const a = A.get(ctx.params.id); const ex = a && E.get(a.examId); if (!a || !ex) throw fail(404, 'No such attempt.');
  if (ctx.user.role === 'student') {
    if (a.studentId !== ctx.user.id || !FINAL.has(a.status)) throw fail(404, 'No such attempt.');
    const out = { attempt: pubAttemptStudent(a), exam: pubExamStudent(ex) };
    if (ex.showAnswers && released(a, ex) && answersOpen(ex)) out.review = paperWithAnswers(a, ex);
    else out.answersNote = ex.showAnswers ? 'Answers appear after the exam has closed for everyone.' : 'This exam does not show answers.';
    return out;
  }
  if (!canSeeExam(ctx.user, ex)) throw fail(404, 'No such attempt.');
  const ev = can(ctx.user, 'evidence');
  return { attempt: pubAttemptStaff(a), exam: ex, student: pub(U.get(a.studentId) || {}), snaps: ev ? Q.lSnap.all(a.id).filter(s => !String(s.why).startsWith('scan:')) : [], scans: ev ? scanList(a) : [], evidenceHidden: !ev, ip: a.ip, fp: a.fp };
});
function paperWithAnswers(a, ex) { return aQs(a, ex).map(q => ({ text: q.text, type: q.type, marks: q.marks, options: q.options, answer: q.answer, answers: q.answers, accepted: q.accepted, unit: q.unit, given: a.answers[q.id] ?? null, awarded: (a.qmarks || {})[q.id], match: (a.match || {})[q.id], model: q.type === 'short' ? q.model : undefined, tests: q.type === 'code' ? (a.codeRes || {})[q.id] : undefined })); }
route('GET', '/api/snaps/:id', { roles: STAFF, perm: 'evidence' }, ctx => {
  const s = Q.gSnap.get(ctx.params.id); const a = s && A.get(s.attempt_id); if (!a || !canSeeExam(ctx.user, E.get(a.examId))) throw fail(404, 'Not found.');
  const buf = Buffer.from(s.img.split(',')[1], 'base64');
  ctx.res.writeHead(200, { 'Content-Type': 'image/jpeg', 'Cache-Control': 'private, no-store', 'Content-Disposition': 'inline', 'X-Evidence-SHA256': s.sha, 'Content-Length': buf.length });
  ctx.res.end(buf);
});
route('POST', '/api/attempts/:id/review', { roles: STAFF, perm: 'review' }, ctx => {
  const [a, ex] = staffAttempt(ctx); if (!FINAL.has(a.status)) throw fail(400, 'The attempt has not finished.');
  const g = {}; for (const q of aQs(a, ex)) if ((q.type === 'short' || q.type === 'code') && ctx.body.grades && ctx.body.grades[q.id] != null) g[q.id] = num(ctx.body.grades[q.id], 0, q.marks, 0);
  const verdict = ['cleared', 'warning', 'malpractice'].includes(ctx.body.verdict) ? ctx.body.verdict : 'cleared';
  a.review = { verdict, note: str(ctx.body.note, 1000), grades: g, by: ctx.user.id, byName: ctx.user.name, at: now() };
  grade(a); a.cert = signCert(a); saveA(a, true);
  audit(ctx, `Reviewed ${(U.get(a.studentId) || {}).name} — ${ex.title}: ${verdict}, ${a.score}/${a.max}`);
  return { attempt: pubAttemptStaff(a) };
});
route('GET', '/api/live', { roles: STAFF, perm: 'monitor', imp: true }, ctx => {
  const out = [];
  for (const a of A.values()) { if (!['lobby', 'ready', 'in-progress'].includes(a.status)) continue; const ex = E.get(a.examId); if (!canSeeExam(ctx.user, ex)) continue; if (a.status === 'in-progress' && now() - (a.lastHb || 0) > 10 * MIN) continue; const l = LIVE.get(a.id); out.push({ ...summary(a), frame: l ? l.frame : null, screen: l && a.watchUntil > now() ? l.screen : null }); }
  return { live: out, now: now() };
});
route('GET', '/api/stream', { roles: [...STAFF, 'super'], imp: true }, ctx => { /* exam events need the monitor permission (checked per message); admins also receive security alerts */
  const { req, res } = ctx;
  res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no', Connection: 'keep-alive' });
  res.write('retry: 3000\n\n');
  const c = { res, user: ctx.user, sid: ctx.sess.id }; streams.add(c);
  req.on('close', () => streams.delete(c));
  return undefined;
});
route('POST', '/api/proctor', { roles: STAFF }, ctx => {
  const cmd = str(ctx.body.cmd, 20), text = str(ctx.body.text, 300).trim();
  const need = { msg: 'message', extend: 'extend', admit: 'admit', reject: 'admit', terminate: 'terminate', roomscan: 'roomscan', watch: 'watch' }[cmd];
  if (!need) throw fail(400, 'Unknown command.');
  if (!can(ctx.user, need)) denied(ctx, need);
  const ids = ctx.body.id === '*' ? [...A.values()].filter(a => ['in-progress', 'lobby', 'ready'].includes(a.status) && canSeeExam(ctx.user, E.get(a.examId))).map(a => a.id) : [str(ctx.body.id, 40)];
  let n = 0;
  for (const id of ids) {
    const a = A.get(id); const ex = a && E.get(a.examId); if (!a || !canSeeExam(ctx.user, ex)) continue;
    const who = (U.get(a.studentId) || {}).name; a.cmds = a.cmds || [];
    if (cmd === 'watch') { const was = a.watchUntil > now(); a.watchUntil = ctx.body.on === false ? 0 : now() + 30e3; a.watchBy = ctx.user.name; if (!was && a.watchUntil) audit(ctx, `Opened the live window of ${who}`); saveA(a); n++; continue; }
    if (cmd === 'roomscan') { if (!['in-progress', 'lobby', 'ready'].includes(a.status)) continue; a.scanReq = { id: rid('s', 6), t: now(), by: ctx.user.name }; addViol(a, 'info', 'Room scan requested by ' + ctx.user.name); saveA(a, true); n++; audit(ctx, `Asked ${who} to scan their room`); bcast('live', ex, summary(a)); continue; }
    if (cmd === 'msg' && text) { a.cmds.push({ t: 'msg', text, from: ctx.user.name }); a.hand = null; addViol(a, 'info', 'Proctor message: ' + text); }
    else if (cmd === 'extend' && a.status === 'in-progress') { const m = int(ctx.body.min, 1, 60, 5); a.deadline += m * MIN; a.extended = (a.extended || 0) + m; a.cmds.push({ t: 'extend', min: m }); addViol(a, 'info', `Proctor added ${m} min`); }
    else if (cmd === 'admit' && a.status === 'lobby') { a.status = 'ready'; a.admittedBy = ctx.user.name; a.cmds.push({ t: 'admit' }); addViol(a, 'info', 'Identity checked and admitted by ' + ctx.user.name); }
    else if (cmd === 'reject' && a.status === 'lobby') { a.status = 'rejected'; a.endReason = text || 'Identity could not be confirmed'; a.cmds.push({ t: 'reject', text: a.endReason }); }
    else if (cmd === 'terminate' && ['in-progress', 'ready'].includes(a.status)) { a.cmds.push({ t: 'terminate', text }); finalize(a, 'terminated', 'Ended by ' + ctx.user.name + (text ? ': ' + text : ''), ctx); n++; continue; }
    else continue;
    saveA(a, true); n++; audit(ctx, `Proctor ${cmd} → ${who}${text ? ': ' + text : ''}`);
    bcast('live', ex, summary(a));
  }
  return { ok: true, n };
});

/* ------------------------------------------------------------------ routes: sitting an exam (student) */
function ownAttempt(ctx) { const a = A.get(ctx.params.id); if (!a || a.studentId !== ctx.user.id) throw fail(404, 'No such attempt.'); return a; }
function bound(ctx, a) { if (a.sid !== ctx.sess.id) throw fail(409, 'This attempt is locked to another sign-in. Ask your proctor for help.'); }
function liveEvent(a, v) { bcast('viol', E.get(a.examId), { id: a.id, type: v.type, label: LABEL[v.type], name: (U.get(a.studentId) || {}).name, detail: v.detail, t: v.t, integrity: integ(a.violations) }); }
route('POST', '/api/exams/:id/checkin', { roles: ['student'], max: 200e3 }, ctx => {
  const ex = E.get(ctx.params.id), u = ctx.user, b = ctx.body;
  if (!ex || ex.cid !== u.cid || ex.year !== u.year) throw fail(404, 'No such exam.');
  let a = [...A.values()].find(x => x.examId === ex.id && x.studentId === u.id);
  if (a && (FINAL.has(a.status) || a.status === 'rejected')) throw fail(409, a.status === 'rejected' ? 'Entry was refused: ' + a.endReason : 'You have already submitted this exam.');
  if (!a && exStatus(ex) !== 'live') throw fail(403, exStatus(ex) === 'upcoming' ? 'This exam has not opened yet.' : 'The start window for this exam has closed.');
  if (ex.ipAllow && ex.ipAllow.length && !ex.ipAllow.some(p => ctx.ip === p || (p.endsWith('.') || p.endsWith(':') ? ctx.ip.startsWith(p) : false))) { audit(ctx, `Check-in refused for ${ex.title}: network ${ctx.ip} not allowed`); throw fail(403, 'This exam can only be taken from the exam centre network.'); }
  if (ex.accessCode) { if (!limit('code:' + u.id + ex.id, 8, 10 * MIN)) throw fail(429, 'Too many wrong codes. Ask your proctor.'); if (!safeEq(str(b.accessCode, 40).trim(), ex.accessCode)) { audit(ctx, `Wrong access code for ${ex.title}`); throw fail(403, 'That access code is not right.'); } }
  if (ex.camera && !okJpeg(b.photo)) throw fail(400, 'A check-in photo from your camera is required.');
  if (!a && ex.practice !== false && !((u.practiceAt || 0) > now() - 3 * 3600e3)) throw fail(409, 'Please finish the system check and the practice round first.', { needPractice: true });
  const fp = str(b.fp, 80);
  const pf = b.preflight && typeof b.preflight === 'object' ? b.preflight : {};
  const checks = {}; for (const [k, v] of Object.entries(pf.checks || {})) if (/^[a-z]{2,10}$/.test(k) && ['ok', 'warn', 'bad', 'skip'].includes(v)) checks[k] = v;
  const preflight = { score: int(pf.score, 0, 100, 0), checks, ms: int(pf.ms, 0, 60000, 0), kbps: int(pf.kbps, 0, 1e7, 0), practice: u.practice || null, device: str(ctx.req.headers['user-agent'], 200), t: now() };
  if (a) {
    if (a.sid !== ctx.sess.id) {
      if (now() - (a.lastHb || 0) < 30e3) { const v = addViol(a, 'device', 'Tried to open the exam from a second sign-in'); saveA(a, true); liveEvent(a, v); audit(ctx, `Blocked second device for ${ex.title}`); throw fail(409, 'This exam is open in another window or device. Close it there first.'); }
      const v = addViol(a, fp && a.fp && fp !== a.fp ? 'device' : 'info', fp && a.fp && fp !== a.fp ? 'Resumed on a different device' : 'Resumed after reconnecting'); liveEvent(a, v);
      a.sid = ctx.sess.id; a.fp = fp || a.fp;
    }
  } else {
    a = { id: rid('a_', 9), examId: ex.id, studentId: u.id, sid: ctx.sess.id, fp, ip: ctx.ip, created: now(), status: ex.requireAdmit ? 'lobby' : 'ready', answers: {}, flags: {}, times: {}, violations: [], cmds: [], extended: 0 };
    audit(ctx, `Checked in to ${ex.title}`);
  }
  if (okJpeg(b.photo)) { const sid = rid('p_', 9); Q.iSnap.run(sid, a.id, now(), 'Check-in photo', sha(b.photo), b.photo); a.checkinSnap = sid; }
  a.cam = !!b.cam; a.preflight = preflight; saveA(a, true); bcast('live', ex, summary(a));
  return state(a);
});
route('POST', '/api/attempts/:id/begin', { roles: ['student'] }, ctx => {
  const a = ownAttempt(ctx); bound(ctx, a); const ex = E.get(a.examId); const u = ctx.user;
  if (a.status === 'in-progress') return state(a);
  if (a.status !== 'ready') throw fail(409, a.status === 'lobby' ? 'Waiting for the proctor to admit you.' : 'This attempt cannot start.');
  if (ex.roomScan === 'checkin' && !(a.scans || []).length) throw fail(409, 'Scan your room first.', { needScan: true });
  let pool = ex.questions.map(q => q.id); if (ex.pick && ex.pick < pool.length) pool = shuffle(pool).slice(0, ex.pick);
  /* every student gets their own random set from the question bank, following the paper setter's rules */
  const drawn = drawFor(ex); a.qs = Object.fromEntries(drawn.map(q => [q.id, q]));
  const all = [...ex.questions.filter(q => pool.includes(q.id)), ...drawn];
  const secs = []; for (const q of all) if (!secs.includes(q.section || '')) secs.push(q.section || '');
  /* questions stay grouped by section (Part A, Part B…), shuffled inside each section */
  a.order = secs.flatMap(sec => { const ids = all.filter(q => (q.section || '') === sec).map(q => q.id); return ex.shuffle ? shuffle(ids) : ids; });
  a.optOrder = {}; for (const q of all) if (q.type === 'mcq' || q.type === 'msq') { const o = q.options.map((_, i) => i); a.optOrder[q.id] = ex.shuffle ? shuffle(o) : o; }
  a.startedAt = now(); a.deadline = a.startedAt + Math.round(ex.duration * (1 + (u.extra || 0) / 100)) * MIN; a.status = 'in-progress'; a.lastHb = now();
  saveA(a, true); audit(ctx, `Started ${ex.title}`); bcast('live', ex, summary(a));
  return state(a);
});
route('GET', '/api/attempts/:id/state', { roles: ['student'] }, ctx => { const a = ownAttempt(ctx); bound(ctx, a); return state(a); });
function inProgress(ctx) { const a = ownAttempt(ctx); bound(ctx, a); if (a.status !== 'in-progress') throw fail(409, 'This exam has ended.', { state: state(a) }); if (now() > a.deadline + 5e3) { finalize(a, 'submitted', 'Time up (server clock)'); throw fail(409, 'Time is up.', { state: state(a) }); } return a; }
route('POST', '/api/attempts/:id/answer', { roles: ['student'], max: 120e3 }, ctx => {
  const a = inProgress(ctx); const ex = E.get(a.examId); const qid = str(ctx.body.qid, 40);
  if (!a.order.includes(qid)) throw fail(400, 'Unknown question.');
  const q = qOf(a, ex, qid); const v = ctx.body.value;
  if (v === null || v === '') delete a.answers[qid];
  else if (q.type === 'mcq') { if (!Number.isInteger(v) || !a.optOrder[qid].includes(v)) throw fail(400, 'Invalid option.'); a.answers[qid] = v; }
  else if (q.type === 'tf') { if (v !== 0 && v !== 1) throw fail(400, 'Invalid option.'); a.answers[qid] = v; }
  else if (q.type === 'msq') { if (!Array.isArray(v) || v.some(x => !Number.isInteger(x) || !a.optOrder[qid].includes(x))) throw fail(400, 'Invalid options.'); if (v.length) a.answers[qid] = [...new Set(v)].sort(); else delete a.answers[qid]; }
  else if (q.type === 'num') a.answers[qid] = str(v, 40);
  else if (q.type === 'fill') a.answers[qid] = str(v, 300);
  else if (q.type === 'code') a.answers[qid] = str(v, 50000);
  else a.answers[qid] = str(v, 20000);
  a.times[qid] = (a.times[qid] || 0) + int(ctx.body.ms, 0, 30 * MIN, 0);
  saveA(a); return { ok: true, saved: now() };
});
route('POST', '/api/attempts/:id/flag', { roles: ['student'] }, ctx => { const a = inProgress(ctx); const qid = str(ctx.body.qid, 40); if (!a.order.includes(qid)) throw fail(400, 'Unknown question.'); a.flags[qid] = !!ctx.body.on; saveA(a); return { ok: true }; });
route('POST', '/api/attempts/:id/event', { roles: ['student'], max: 120e3 }, ctx => {
  const a = ownAttempt(ctx); bound(ctx, a); const ex = E.get(a.examId);
  if (a.status !== 'in-progress') return state(a);
  const type = str(ctx.body.type, 20); if (!CLIENT_EVENTS.has(type)) throw fail(400, 'Unknown event.');
  if (!limit(`ev:${a.id}:${type}`, type === 'tab' ? 1 : 1, type === 'tab' ? 1500 : 6000)) return { ...state(a), ignored: true };
  const v = addViol(a, type, str(ctx.body.detail, 200));
  if (okJpeg(ctx.body.snap) && Q.nSnap.get(a.id).n < 40) Q.iSnap.run(rid('p_', 9), a.id, now(), LABEL[type], sha(ctx.body.snap), ctx.body.snap);
  liveEvent(a, v);
  if (CAM_EVENTS.has(type) && camEnforce(a, ex)) return state(a);
  if (type === 'tab') { const used = countTabs(a); if (used > ex.maxTabs) { if (ex.onExceed === 'submit') { finalize(a, 'auto-submitted', `Tab switch limit exceeded (${used} of ${ex.maxTabs})`); return state(a); } a.flagged = true; } }
  saveA(a); return state(a);
});
route('POST', '/api/attempts/:id/heartbeat', { roles: ['student'], max: 120e3 }, ctx => {
  const a = ownAttempt(ctx); bound(ctx, a); const ex = E.get(a.examId); const t = now();
  if (a.ip && a.ip !== ctx.ip && a.status === 'in-progress') { const v = addViol(a, 'ip', `${a.ip} → ${ctx.ip}`); liveEvent(a, v); }
  a.ip = ctx.ip;
  if (a.offline) { addViol(a, 'info', `Signal back after ${Math.round((t - a.lastHb) / 1000)} s`); a.offline = 0; }
  a.lastHb = t; a.cam = ctx.body.cam !== false; a.screenOn = ctx.body.screenOn !== false;
  const ui = ctx.body.ui && typeof ctx.body.ui === 'object' ? { q: int(ctx.body.ui.q, 0, 500, 0), qid: str(ctx.body.ui.qid, 40), focus: ctx.body.ui.focus !== false, fs: !!ctx.body.ui.fs, scanning: !!ctx.body.ui.scanning } : null;
  const prev = LIVE.get(a.id) || {};
  const gotFrame = okJpeg(ctx.body.frame, 60000);
  if (ex.camera && a.status === 'in-progress' && (ctx.body.cam === false || t - (prev.frameTs || a.startedAt || t) > 25e3) && limit('hbcam:' + a.id, 1, 15e3)) { const v = addViol(a, 'nocam', ctx.body.cam === false ? 'Camera is off' : 'No camera picture received for 25 s'); liveEvent(a, v); camEnforce(a, ex); }
  LIVE.set(a.id, { frameTs: gotFrame ? t : (prev.frameTs || a.startedAt || t), frame: gotFrame ? ctx.body.frame : prev.frame, screen: okJpeg(ctx.body.screen, 90000) ? ctx.body.screen : prev.screen, ui: ui || prev.ui, ts: t });
  if (a.status === 'in-progress' && t > a.deadline + CFG.grace) finalize(a, 'submitted', 'Time up (server clock)');
  const cmds = a.cmds || []; a.cmds = []; saveA(a);
  const l = LIVE.get(a.id) || {}; const watched = a.watchUntil > t;
  bcast('hb', ex, { ...summary(a), frame: l.frame || null, screen: watched ? l.screen || null : null, ui: watched && l.ui ? { ...l.ui, ans: a.answers[l.ui.qid] ?? null } : null });
  return { camMisses: camCount(a), camLimit: ex.camera ? camLimit(ex) : null, fast: watched, scanReq: a.scanReq && !a.scanReq.done && !a.scanReq.failed ? a.scanReq.id : null, status: a.status, deadline: a.deadline || 0, now: t, cmds, tabsUsed: countTabs(a), integrity: integ(a.violations), endReason: a.endReason || '', ...(FINAL.has(a.status) ? resultFor(a, ex) : {}) };
});
/* ------------------------------------------------------------------ practice round: 2–5 random general questions, the same kind for everyone, graded on the server */
const PRACTICE = new Map();
function practiceSet() {
  const r = n => crypto.randomInt(n);
  const T = [
    () => { const a = 12 + r(60), b = 5 + r(40); return [`${a} + ${b} = ?`, a + b]; },
    () => { const a = 3 + r(10), b = 3 + r(10); return [`${a} × ${b} = ?`, a * b]; },
    () => { const x = 2 + r(10), a = 2 + r(7), b = 1 + r(15); return [`Solve for x:  ${a}x + ${b} = ${a * x + b}`, x]; },
    () => { const p = [10, 20, 25, 50][r(4)], n = (2 + r(9)) * 20; return [`What is ${p}% of ${n}?`, n * p / 100]; },
    () => { const s0 = 1 + r(9), d = 2 + r(6); return [`What comes next?  ${s0}, ${s0 + d}, ${s0 + 2 * d}, ${s0 + 3 * d}, …`, s0 + 4 * d]; },
    () => { const a = 40 + r(60), b = 7 + r(30); return [`${a} − ${b} = ?`, a - b]; },
    () => { const h = 2 + r(5); return [`How many minutes are there in ${h} hours?`, h * 60]; },
    () => { const a = 4 + r(9); return [`${a}² = ?`, a * a]; },
    () => { const a = 2 + r(8), b = a * (2 + r(8)); return [`${b} ÷ ${a} = ?`, b / a]; },
  ];
  const n = 2 + r(4);
  return shuffle(T.map((_, i) => i)).slice(0, n).map(i => {
    const [text, ans] = T[i](); const opts = new Set([ans]);
    while (opts.size < 4) { const v = ans + [1, 2, 3, 4, 5, 10, -1, -2, -3, -4, -5, -10][r(12)]; if (v >= 0) opts.add(v); }
    const options = shuffle([...opts]); return { id: rid('pq', 5), text, options: options.map(String), answer: options.indexOf(ans) };
  });
}
route('GET', '/api/practice', { roles: ['student'] }, ctx => {
  if (!limit('prac:' + ctx.user.id, 20, 3600e3)) throw fail(429, 'Too many practice rounds. Take a short break.');
  const id = rid('pr', 8), qs = practiceSet(); PRACTICE.set(id, { uid: ctx.user.id, qs, t: now() });
  return { id, minutes: 3, questions: qs.map(q => ({ id: q.id, text: q.text, options: q.options })) };
});
route('POST', '/api/practice/:id', { roles: ['student'] }, ctx => {
  const P = PRACTICE.get(ctx.params.id); if (!P || P.uid !== ctx.user.id) throw fail(404, 'Practice round expired. Start a new one.');
  PRACTICE.delete(ctx.params.id);
  const ans = ctx.body.answers && typeof ctx.body.answers === 'object' ? ctx.body.answers : {};
  const review = P.qs.map(q => { const g = Number.isInteger(ans[q.id]) && ans[q.id] >= 0 && ans[q.id] < 4 ? ans[q.id] : null; return { text: q.text, options: q.options, answer: q.answer, given: g }; });
  const correct = review.filter(q => q.given === q.answer).length;
  const u = ctx.user; u.practiceAt = now(); u.practice = { correct, total: review.length, tabs: int(ctx.body.tabs, 0, 99, 0), camOff: !!ctx.body.camOff, sec: Math.round((now() - P.t) / 1000), t: now() }; saveU(u);
  audit(ctx, `Completed the practice round: ${correct}/${review.length}, ${u.practice.tabs} tab switch(es)`);
  return { correct, total: review.length, review };
});
route('POST', '/api/net-test', { max: 400e3, imp: true }, ctx => { if (!limit('net:' + ctx.sess.id, 12, 60e3)) throw fail(429, 'Slow down.'); return { ok: true, bytes: str(ctx.body.d, 400e3).length }; });

/* ------------------------------------------------------------------ program evaluation queue (runs every test, including hidden ones) */
const CODEQ = []; let codeBusy = false;
function codeQs(a) { const ex = E.get(a.examId); return ex ? aQs(a, ex).filter(q => q.type === 'code') : []; }
function queueCode(a) { if (!codeQs(a).length) return; a.codePending = true; saveA(a, true); if (!CODEQ.includes(a.id)) CODEQ.push(a.id); pumpCode(); }
async function pumpCode() {
  if (codeBusy) return; codeBusy = true;
  try {
    while (CODEQ.length) {
      const a = A.get(CODEQ.shift()); if (!a) continue; const ex = E.get(a.examId); a.codeRes = a.codeRes || {}; let failed = false;
      for (const q of codeQs(a)) {
        const code = a.answers[q.id];
        if (!code || !String(code).trim() || String(code).trim() === String(q.starter || '').trim()) { a.codeRes[q.id] = { pct: 0, passed: 0, total: q.tests.length, empty: true, details: [] }; continue; }
        try {
          const r = await RUNNER.run({ lang: q.lang, code, tests: q.tests.map(t => ({ input: t.input, output: t.output })), timeLimit: q.timeLimit });
          a.codeRes[q.id] = { pct: r.total ? Math.round(r.passed / r.total * 100) : 0, passed: r.passed, total: r.total, compile: r.compile.ok ? null : r.compile.error, details: r.results.map((x, i) => ({ status: x.status, ok: x.ok, ms: x.ms, hidden: !!q.tests[i].hidden, got: x.stdout.slice(0, 600), err: x.stderr.slice(0, 400) })), t: now() };
        } catch (e) { failed = true; a.codeRes[q.id] = { pct: 0, passed: 0, total: q.tests.length, error: 'The code runner was unavailable. Use “Re-run programs” in the review.', details: [] }; }
      }
      a.codePending = false; a.codeFailed = failed; grade(a); a.cert = signCert(a); saveA(a, true);
      bcast('done', ex, { id: a.id, status: a.status, reason: 'Programs evaluated' });
      audit(null, `Programs evaluated for ${(U.get(a.studentId) || {}).name} — ${ex ? ex.title : ''}: ${codeQs(a).map(q => (a.codeRes[q.id] || {}).passed + '/' + (a.codeRes[q.id] || {}).total).join(', ')} tests passed`);
    }
  } finally { codeBusy = false; }
}
route('GET', '/api/runner', { imp: true }, () => RUNNER.info());
route('POST', '/api/attempts/:id/run', { roles: ['student'], max: 120e3 }, async ctx => {
  const a = inProgress(ctx); const ex = E.get(a.examId); const qid = str(ctx.body.qid, 40);
  const q = a.order.includes(qid) && qOf(a, ex, qid); if (!q || q.type !== 'code') throw fail(400, 'Not a programming question.');
  if (!limit('run:' + a.id, 1, 2500)) throw fail(429, 'Please wait a moment between runs.');
  a.runs = (a.runs || 0) + 1; if (a.runs > 200) throw fail(429, 'Run limit reached for this exam (200 runs).');
  const code = str(ctx.body.code, 50000); a.answers[qid] = code; saveA(a);
  const samples = q.tests.filter(t => !t.hidden); const custom = ctx.body.custom != null && String(ctx.body.custom).length ? str(ctx.body.custom, 10000) : null;
  const tests = custom != null ? [{ input: custom, output: null }] : samples.map(t => ({ input: t.input, output: t.output }));
  let r; try { r = await RUNNER.run({ lang: q.lang, code, tests, timeLimit: q.timeLimit }); } catch { throw fail(503, 'The code runner is busy or unavailable. Your code is saved — try again shortly.'); }
  return { compile: r.compile, custom: custom != null, results: r.results.map((x, i) => ({ status: custom != null ? (x.status === 'wrong-answer' ? 'ok' : x.status) : x.status, ok: x.ok, ms: x.ms, input: tests[i].input, expected: tests[i].output, got: x.stdout, err: x.stderr })), passed: custom != null ? null : r.passed, total: custom != null ? null : r.total, runsLeft: 200 - a.runs };
});
route('POST', '/api/code/try', { roles: STAFF, perm: 'schedule', max: 400e3 }, async ctx => {
  const b = ctx.body; if (!limit('try:' + ctx.sess.id, 20, 60e3)) throw fail(429, 'Slow down.');
  const tests = (Array.isArray(b.tests) ? b.tests : []).slice(0, 25).map(t => ({ input: str(t.input, 10000), output: t.output == null || t.output === '' ? null : str(t.output, 10000) }));
  try { return await RUNNER.run({ lang: str(b.lang, 20), code: str(b.code, 50000), tests: tests.length ? tests : [{ input: '', output: null }], timeLimit: num(b.timeLimit, 1, 10, 2) }); }
  catch { throw fail(503, 'The code runner is unavailable.'); }
});
route('POST', '/api/attempts/:id/recode', { roles: STAFF, perm: 'review' }, ctx => { const [a] = staffAttempt(ctx); if (!FINAL.has(a.status)) throw fail(400, 'Not finished.'); queueCode(a); audit(ctx, 'Re-ran program evaluation'); return { ok: true }; });

function scanList(a) { return (a.scans || []).map(s => ({ ...s, frames: Q.lSnap.all(a.id).filter(x => x.why === 'scan:' + s.id).map(x => x.id) })); }
route('POST', '/api/attempts/:id/roomscan', { roles: ['student'], max: 1400e3 }, ctx => {
  const a = ownAttempt(ctx); bound(ctx, a); const ex = E.get(a.examId); const b = ctx.body; const id = str(b.scanId, 20);
  const isCheckin = id === 'checkin' && ex.roomScan === 'checkin' && ['lobby', 'ready'].includes(a.status);
  const isReq = a.scanReq && a.scanReq.id === id && !a.scanReq.done;
  if (!isCheckin && !isReq) throw fail(409, 'No room scan was requested.');
  const frames = (Array.isArray(b.frames) ? b.frames : []).filter(f => okJpeg(f, 45000)).slice(0, 40);
  if (frames.length < 8) throw fail(400, 'The scan was too short. Please do it again, slowly.');
  const sid = isCheckin ? 'c' + rid('', 5) : id;
  for (const f of frames) Q.iSnap.run(rid('p_', 9), a.id, now(), 'scan:' + sid, sha(f), f);
  a.scans = a.scans || []; a.scans.push({ id: sid, t: now(), n: frames.length, by: isCheckin ? 'check-in' : a.scanReq.by, kind: isCheckin ? 'Check-in scan' : 'Requested scan', facing: str(b.facing, 12) });
  let extra = 0;
  if (isReq) { a.scanReq.done = true; if (a.status === 'in-progress') { extra = Math.min(120e3, now() - a.scanReq.t); a.deadline += extra; } }
  addViol(a, 'info', `Room scan received (${frames.length} frames)${extra ? `, ${Math.round(extra / 1000)} s added to the clock` : ''}`);
  saveA(a, true); audit(ctx, `Uploaded a room scan for ${ex.title}`);
  bcast('scan', ex, { id: a.id, name: ctx.user.name, exam: ex.title, scanId: sid, n: frames.length, t: now() }); bcast('live', ex, summary(a));
  return { ok: true, extraSec: Math.round(extra / 1000), deadline: a.deadline || 0 };
});
route('POST', '/api/attempts/:id/hand', { roles: ['student'] }, ctx => {
  const a = ownAttempt(ctx); bound(ctx, a); if (!['in-progress', 'lobby', 'ready'].includes(a.status)) throw fail(409, 'Not in an exam.');
  if (!limit('hand:' + a.id, 3, 60e3)) throw fail(429, 'Your proctor has been told. Please wait.');
  a.hand = { t: now(), text: str(ctx.body.text, 200) }; addViol(a, 'info', 'Raised hand' + (a.hand.text ? ': ' + a.hand.text : '')); saveA(a);
  const ex = E.get(a.examId); bcast('hand', ex, { id: a.id, name: ctx.user.name, exam: ex.title, text: a.hand.text, t: a.hand.t }); bcast('live', ex, summary(a));
  return { ok: true };
});
route('GET', '/api/scans', { roles: STAFF, perm: 'evidence', imp: true }, ctx => {
  const out = [];
  for (const a of A.values()) { if (!a.scans || !a.scans.length) continue; const ex = E.get(a.examId); if (!canSeeExam(ctx.user, ex)) continue; const u = U.get(a.studentId) || {}; for (const s of scanList(a)) out.push({ ...s, attemptId: a.id, name: u.name, username: u.username, exam: ex.title, status: a.status }); }
  return { scans: out.sort((x, y) => y.t - x.t).slice(0, 60), pending: [...A.values()].filter(a => a.scanReq && !a.scanReq.done && canSeeExam(ctx.user, E.get(a.examId))).map(a => ({ attemptId: a.id, name: (U.get(a.studentId) || {}).name, t: a.scanReq.t, by: a.scanReq.by, failed: !!a.scanReq.failed })) };
});
/* Anyone who is not an admin trying to save, print, screenshot or download is reported to the admins. */
const ATTEMPT_KINDS = { save: 'save the page', print: 'print the page', screenshot: 'take a screenshot', image: 'save an image', download: 'download data', devtools: 'open developer tools', copy: 'copy protected content' };
route('POST', '/api/security/attempt', { imp: true }, ctx => {
  const who = ctx.real || ctx.user; if (who.role === 'admin' || who.role === 'super') return { ok: true };
  const kind = ATTEMPT_KINDS[ctx.body.kind] ? ctx.body.kind : 'download';
  if (!limit('sec:' + ctx.sess.id + kind, 3, 60e3)) return { ok: true, throttled: true };
  const where = str(ctx.body.where, 60);
  alertAdmins('download', 'high', `${who.name} (${who.role}) tried to ${ATTEMPT_KINDS[kind]}${where ? ' on ' + where : ''}`, ctx);
  audit(ctx, `BLOCKED attempt to ${ATTEMPT_KINDS[kind]}${where ? ' on ' + where : ''}`);
  const a = [...A.values()].find(x => x.studentId === who.id && x.status === 'in-progress');
  if (a) { const v = addViol(a, 'save', 'Tried to ' + ATTEMPT_KINDS[kind]); saveA(a); liveEvent(a, v); }
  return { ok: true };
});
route('GET', '/api/perms', { roles: ['admin'] }, ctx => ({ defs: PERMS, defaults: examinerDefaults(ctx.user.cid), examiners: [...U.values()].filter(u => u.role === 'examiner' && u.cid === ctx.user.cid).map(u => ({ id: u.id, name: u.name, username: u.username, overrides: u.perms || {}, effective: perms(u) })) }));
route('POST', '/api/perms', { roles: ['admin'], stepup: true }, ctx => {
  const d = {}; for (const k of Object.keys(PERMS)) d[k] = !!(ctx.body.defaults || {})[k];
  const before = examinerDefaults(ctx.user.cid); const col = C.get(ctx.user.cid); col.perms = d; saveC(col);
  const ch = Object.keys(PERMS).filter(k => before[k] !== d[k]).map(k => `${d[k] ? '+' : '−'}${k}`).join(' ');
  audit(ctx, `Changed examiner default permissions: ${ch || 'no change'}`); alertAdmins('perms', 'low', `Examiner default permissions changed: ${ch || 'no change'}`, ctx);
  return { ok: true };
});
route('POST', '/api/users/:id/perms', { roles: ['admin'], stepup: true }, ctx => {
  const u = target(ctx); if (u.role !== 'examiner') throw fail(400, 'Permissions apply to examiners.');
  const o = {}; for (const [k, v] of Object.entries(ctx.body.overrides || {})) if (k in PERMS && typeof v === 'boolean') o[k] = v;
  u.perms = o; saveU(u);
  audit(ctx, `Set permission overrides for ${u.name}: ${Object.entries(o).map(([k, v]) => (v ? '+' : '−') + k).join(' ') || 'none (uses defaults)'}`);
  return { effective: perms(u) };
});
route('GET', '/api/alerts', { roles: ['admin', 'super'] }, ctx => ctx.user.role === 'super'
  ? { alerts: db.prepare('SELECT * FROM alerts ORDER BY id DESC LIMIT 200').all(), unseen: db.prepare('SELECT count(*) AS n FROM alerts WHERE seen=0').get().n }
  : { alerts: db.prepare('SELECT * FROM alerts WHERE cid=? ORDER BY id DESC LIMIT 200').all(ctx.user.cid), unseen: db.prepare('SELECT count(*) AS n FROM alerts WHERE seen=0 AND cid=?').get(ctx.user.cid).n });
route('POST', '/api/alerts/seen', { roles: ['admin', 'super'] }, ctx => { if (ctx.user.role === 'super') db.prepare('UPDATE alerts SET seen=1 WHERE seen=0').run(); else db.prepare('UPDATE alerts SET seen=1 WHERE seen=0 AND cid=?').run(ctx.user.cid); return { ok: true }; });
route('GET', '/api/attempts/:id/report.html', { roles: STAFF, perm: 'download', what: 'an evidence report' }, ctx => {
  const [a, ex] = staffAttempt(ctx); const u = U.get(a.studentId) || {};
  const h = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const snaps = db.prepare('SELECT t,why,sha,img FROM snaps WHERE attempt_id=? ORDER BY t').all(a.id);
  const off = t => { const s = Math.max(0, Math.round((t - (a.startedAt || a.created)) / 1000)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`; };
  const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Evidence — ${h(u.name)} — ${h(ex.title)}</title><style>body{font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:30px auto;padding:0 16px;color:#06222e}h1{font-size:26px}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #cde;padding:6px;text-align:left}.g{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:8px}.g img{width:100%;border-radius:6px}.g div{font-size:12px}</style></head><body>
<h1>Evidence report</h1><p><b>${h(u.name)}</b> (${h(u.username)}) · ${h(ex.title)}<br>Started ${h(new Date(a.startedAt || a.created).toISOString())} · status ${h(a.status)} · score ${h(a.score)}/${h(a.max)} (${h(a.pct)}%) · integrity ${integ(a.violations)}<br>Certificate ${h(a.cert || '—')} · verdict ${h(a.review ? a.review.verdict : 'not reviewed')}</p>
<p>Generated ${h(new Date().toISOString())} by ${h(ctx.user.name)}. Each image lists the SHA-256 of the stored original.</p>
<h2>Timeline</h2><table><tr><th>Time</th><th>Event</th><th>Detail</th></tr>${(a.violations || []).map(v => `<tr><td>${off(v.t)}</td><td>${h(LABEL[v.type] || v.type)}</td><td>${h(v.detail)}</td></tr>`).join('')}</table>
<h2>Images (${snaps.length})</h2><div class="g">${snaps.map(s => `<div><img src="${s.img}" alt=""><br>${off(s.t)} · ${h(String(s.why).startsWith('scan:') ? 'Room scan' : s.why)}<br><code>${h(s.sha.slice(0, 16))}…</code></div>`).join('')}</div></body></html>`;
  audit(ctx, `Downloaded the evidence report for ${u.name} — ${ex.title}`);
  ctx.res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Disposition': `attachment; filename="evidence-${u.username}-${a.id}.html"`, 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; img-src data:; style-src 'unsafe-inline'" });
  ctx.res.end(html);
});
route('POST', '/api/attempts/:id/submit', { roles: ['student'] }, ctx => { const a = ownAttempt(ctx); bound(ctx, a); if (a.status === 'in-progress') finalize(a, 'submitted', '', ctx); return state(a); });

/* ------------------------------------------------------------------ static files (whitelisted, preloaded) */
const PUB = path.join(__dirname, 'public');
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json' };
const FILES = new Map();
for (const f of fs.readdirSync(PUB)) { const ext = path.extname(f); if (!TYPES[ext]) continue; const buf = fs.readFileSync(path.join(PUB, f)); FILES.set('/' + f, { buf, type: TYPES[ext], etag: '"' + sha(buf).slice(0, 16) + '"' }); }
function serveStatic(req, res, p) {
  if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
  const f = FILES.get(p === '/' ? '/index.html' : p);
  if (!f) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found'); }
  if (req.headers['if-none-match'] === f.etag) { res.writeHead(304); return res.end(); }
  res.writeHead(200, { 'Content-Type': f.type, 'Content-Length': f.buf.length, ETag: f.etag, 'Cache-Control': f.type.startsWith('text/html') ? 'no-cache' : 'public, max-age=300' });
  res.end(req.method === 'HEAD' ? undefined : f.buf);
}

/* ------------------------------------------------------------------ first run: admin + optional demo data */
let DUMMY = '';
const BANK = {
  MA101: { m: [['Derivative of sin x?', ['cos x', '−cos x', 'tan x', 'sec² x'], 0], ['∫ (1/x) dx equals', ['x²/2 + C', 'ln|x| + C', 'eˣ + C', '1/x² + C'], 1], ['Determinant of the 3×3 identity matrix?', ['0', '3', '1', '9'], 2], ['lim (x→0) sin x / x =', ['0', '∞', 'undefined', '1'], 3]], s: [['State the Mean Value Theorem.', ['continuous', 'differentiable', 'interval', 'derivative', 'slope']]] },
  CS102: { m: [['Size of char in C?', ['1 byte', '2 bytes', '4 bytes', 'Depends on compiler only'], 0], ['Operator that gives the address of a variable?', ['*', '&', '->', '#'], 1], ['Loop that always runs at least once?', ['for', 'while', 'do-while', 'goto'], 2], ['Format specifier for int?', ['%f', '%c', '%s', '%d'], 3]], s: [['Explain call by value vs call by reference.', ['copy', 'address', 'pointer', 'original', 'modify']]] },
  CS201: { m: [['A stack follows', ['LIFO', 'FIFO', 'Random access', 'Priority order'], 0], ['Worst-case time of quicksort?', ['O(n log n)', 'O(n²)', 'O(n)', 'O(log n)'], 1], ['BFS is implemented with a', ['stack', 'heap', 'queue', 'tree'], 2], ['A height-balanced BST is', ['Heap', 'Trie', 'B-tree', 'AVL tree'], 3]], s: [['Why is hash-table lookup O(1) on average?', ['hash', 'index', 'collision', 'array', 'constant']]] },
  EC202: { m: [['Which is a universal gate?', ['NAND', 'XOR', 'OR', 'AND'], 0], ['Decimal 10 in binary?', ['1001', '1010', '1100', '0110'], 1], ['A flip-flop stores', ['1 byte', '4 bits', '1 bit', '2 bits'], 2], ['K-maps are used for', ['Signal filtering', 'Memory mapping', 'Clocking', 'Boolean simplification'], 3]], s: [['Differentiate combinational and sequential circuits.', ['memory', 'output', 'input', 'clock', 'state']]] },
  CS301: { m: [['Normalization mainly reduces', ['redundancy', 'security', 'speed', 'storage engines'], 0], ['A primary key must be', ['nullable', 'unique and not null', 'a foreign key', 'an integer'], 1], ['SQL command that removes a whole table?', ['DELETE', 'TRUNCATE ROW', 'DROP', 'REMOVE'], 2], ['The A in ACID stands for', ['Availability', 'Accuracy', 'Authorization', 'Atomicity'], 3], ['Which join keeps every row of the left table?', ['LEFT JOIN', 'INNER JOIN', 'CROSS JOIN', 'SELF JOIN'], 0], ['Normal form that removes transitive dependency?', ['1NF', '3NF', '2NF', '5NF'], 1]], s: [['Explain the purpose of an index in a database.', ['search', 'faster', 'b-tree', 'lookup', 'query']]] },
  CS302: { m: [['How many necessary conditions for deadlock?', ['4', '3', '2', '5'], 0], ['Scheduling that picks the shortest job next?', ['FCFS', 'SJF', 'Round robin', 'LIFO'], 1], ['Belady’s anomaly occurs with', ['LRU', 'Optimal', 'FIFO', 'Clock'], 2], ['Semaphores are used for', ['paging', 'compilation', 'networking', 'synchronization'], 3]], s: [['What is thrashing?', ['paging', 'memory', 'swap', 'cpu', 'page fault']]] },
  CS401: { m: [['Number of OSI layers?', ['7', '5', '4', '6'], 0], ['Default HTTP port?', ['21', '80', '443', '25'], 1], ['IP works at which layer?', ['Transport', 'Data link', 'Network', 'Session'], 2], ['TCP connection setup uses a', ['2-way exchange', 'token pass', 'broadcast', '3-way handshake'], 3]], s: [['Compare TCP and UDP.', ['reliable', 'connection', 'ordered', 'fast', 'datagram']]] },
  CS402: { m: [['Overfitting usually means', ['high variance', 'high bias', 'low variance', 'no training'], 0], ['k in k-NN is the number of', ['layers', 'neighbours', 'clusters', 'features'], 1], ['Which is supervised learning?', ['k-means', 'PCA', 'classification', 'apriori'], 2], ['Gradient descent minimises the', ['accuracy', 'dataset', 'learning rate', 'loss'], 3]], s: [['What is the bias–variance trade-off?', ['bias', 'variance', 'underfit', 'overfit', 'error']]] },
};
const SUBJ = [['Mathematics I', 'MA101', 1, 1], ['Programming in C', 'CS102', 1, 2], ['Data Structures', 'CS201', 2, 3], ['Digital Electronics', 'EC202', 2, 4], ['Database Systems', 'CS301', 3, 5], ['Operating Systems', 'CS302', 3, 6], ['Computer Networks', 'CS401', 4, 7], ['Machine Learning', 'CS402', 4, 8]];
const MODELS = {'MA101': "If a function f is continuous on the closed interval [a, b] and differentiable on the open interval (a, b), then there is a point c in (a, b) where the derivative f'(c) equals the slope (f(b) - f(a)) / (b - a).", 'CS102': 'In call by value a copy of the argument is passed, so changes inside the function do not modify the original variable. In call by reference the address, a pointer or reference, is passed, so the function can modify the original variable.', 'CS201': 'A hash function converts the key directly into an array index, so the element is found in constant time on average. Collisions are handled by chaining or open addressing, and a low load factor keeps lookup O(1).', 'EC202': 'Combinational circuits give outputs that depend only on the current inputs and have no memory. Sequential circuits depend on the current inputs and the previous state, so they have memory elements such as flip-flops and usually a clock.', 'CS301': 'An index is a data structure, usually a B-tree, that lets the database find rows quickly without scanning the whole table, which makes search and lookup queries faster at the cost of extra storage and slower writes.', 'CS302': 'Thrashing happens when a system spends most of its time paging, swapping pages in and out of memory because processes do not have enough frames, so page faults rise and CPU utilisation drops sharply.', 'CS401': 'TCP is connection oriented and reliable, delivering ordered data with acknowledgements, retransmission and flow control. UDP is connectionless and sends independent datagrams without guarantees, so it is faster with lower overhead.', 'CS402': 'The bias variance trade-off is the balance between underfitting and overfitting. High bias models are too simple and underfit, high variance models are too complex and overfit, and the goal is to minimise total error on new data.'};
const bankQs = code => { const b = BANK[code]; return [...b.m.map(([t, o, a], i) => ({ id: rid('q', 8), type: 'mcq', text: t, options: o.slice(), answer: a, marks: 2, bloom: ['L1', 'L2', 'L3', 'L2'][i % 4], co: 'CO' + (1 + i % 3), po: ['PO1', ...(i % 2 ? ['PO2'] : [])], difficulty: ['Easy', 'Medium', 'Medium', 'Hard'][i % 4], topic: 'Unit ' + (1 + i % 3) })), ...b.s.map(([t, k]) => ({ id: rid('q', 8), type: 'short', text: t, keywords: k.slice(), model: MODELS[code] || '', marks: 4, bloom: 'L4', co: 'CO3', po: ['PO2', 'PO3'], difficulty: 'Hard', topic: 'Unit 3' }))]; };
/* a mixed paper showing every question type: objective, subjective and programming */
const mixedPaper = () => [
  { id: rid('q', 8), section: 'Part A — Objective', type: 'mcq', text: 'Which data structure gives O(1) average lookup by key?', options: ['Linked list', 'Hash table', 'Binary heap', 'Stack'], answer: 1, marks: 2 },
  { id: rid('q', 8), section: 'Part A — Objective', type: 'msq', text: 'Select ALL the stable sorting algorithms.', options: ['Merge sort', 'Quick sort', 'Insertion sort', 'Heap sort'], answers: [0, 2], marks: 2 },
  { id: rid('q', 8), section: 'Part A — Objective', type: 'tf', text: 'A primary key column may contain NULL values.', options: ['True', 'False'], answer: 1, marks: 1 },
  { id: rid('q', 8), section: 'Part A — Objective', type: 'num', text: 'How many edges does a complete graph with 6 vertices have?', answer: 15, tol: 0, unit: 'edges', marks: 2 },
  { id: rid('q', 8), section: 'Part A — Objective', type: 'fill', text: 'The SQL keyword used to remove duplicate rows from a result is ____.', accepted: ['DISTINCT'], cs: false, marks: 1 },
  { id: rid('q', 8), section: 'Part B — Subjective', type: 'short', text: 'Explain the purpose of an index in a database.', keywords: ['search', 'faster', 'b-tree', 'lookup', 'query'], model: MODELS.CS301, marks: 4 },
  { id: rid('q', 8), section: 'Part C — Programming', type: 'code', lang: 'python', timeLimit: 2, marks: 6, text: 'Read an integer n, then n integers on the next line. Print their sum on the first line and the largest value on the second line.', starter: 'n = int(input())\nnums = list(map(int, input().split()))\n# write your code below\n', model: 'n = int(input())\nnums = list(map(int, input().split()))\nprint(sum(nums))\nprint(max(nums))\n', tests: [{ input: '3\n4 9 2\n', output: '15\n9', hidden: false }, { input: '1\n-5\n', output: '-5\n-5', hidden: false }, { input: '5\n10 20 30 40 50\n', output: '150\n50', hidden: true }, { input: '4\n-1 -7 -3 -2\n', output: '-13\n-1', hidden: true }, { input: '6\n0 0 0 0 0 1\n', output: '1\n1', hidden: true }] },
  { id: rid('q', 8), section: 'Part C — Programming', type: 'code', lang: 'c', timeLimit: 2, marks: 6, text: 'Write a C program that reads n (0 ≤ n ≤ 20) and prints n! (n factorial).', starter: '#include <stdio.h>\n\nint main(void) {\n    int n;\n    scanf("%d", &n);\n    // your code here\n    return 0;\n}\n', model: '#include <stdio.h>\nint main(void){int n;scanf("%d",&n);unsigned long long f=1;for(int i=2;i<=n;i++)f*=i;printf("%llu\\n",f);return 0;}\n', tests: [{ input: '5\n', output: '120', hidden: false }, { input: '0\n', output: '1', hidden: false }, { input: '10\n', output: '3628800', hidden: true }, { input: '20\n', output: '2432902008176640000', hidden: true }] },
];
route('GET', '/api/bank', { roles: STAFF, perm: 'schedule' }, ctx => { const col = C.get(ctx.user.cid) || {}; const bank = {}; for (const q of B.values()) if (q.cid === ctx.user.cid) (bank[q.subject] ||= []).push(bankPublic(q)); const topics = {}; for (const q of B.values()) if (q.cid === ctx.user.cid && q.topic) (topics[q.subject] ||= new Set()).add(q.topic); return { subjects: (col.subjects || []).map(x => ({ s: x.name, code: x.code, y: x.year, sem: x.sem, cos: x.cos || [], topics: [...(topics[x.code] || [])].sort(), count: (bank[x.code] || []).length })), bank, mixed: mixedPaper(), runner: RUNNER.info() }; });
const { cleanDraw, drawCheck, drawFor, bankPublic, platformStats, qCountOf } = require('./lib/college-routes.js')({ route, fail, str, int, num, now, rid, say, audit, alertAdmins, hashPw, pwPolicy, CFG, RUNNER, MIN, U, S, E, A, B, C, saveU, saveC, saveB, Q, userIn, collegeByCode, killSession, cleanQuestion, shuffle, STAFF, pub, brandOf, FINAL });

async function firstRun() {
  DUMMY = await hashPw(crypto.randomBytes(12).toString('hex'));
  if (CFG.demo && !U.size) return seedDemo();
  /* the platform owner (super admin) creates colleges and their admins */
  if (![...U.values()].some(u => u.role === 'super')) {
    const username = (env.SUPER_ADMIN_USERNAME || 'owner').toLowerCase();
    let pw = env.SUPER_ADMIN_PASSWORD, gen = false;
    if (!pw) { pw = crypto.randomBytes(12).toString('base64url') + '9'; gen = true; }
    const bad = pwPolicy(pw, username); if (bad) { console.error('SUPER_ADMIN_PASSWORD rejected:', bad); process.exit(1); }
    saveU({ id: rid('u_', 9), cid: null, username, name: env.SUPER_ADMIN_NAME || 'Platform Administrator', role: 'super', dept: 'Platform', active: true, created: now(), pass: await hashPw(pw), mustChange: true });
    audit(null, 'Created platform administrator ' + username);
    say(`Platform administrator "${username}" created (sign in without a college code).${gen ? ' Temporary password: ' + pw : ''} You must set a new password and enrol an authenticator at first sign-in.`);
  }
  /* optional: a first college from the environment (single-college installs) */
  if (!C.size && env.ADMIN_PASSWORD) {
    const code = String(env.COLLEGE_CODE || 'MAIN').toUpperCase(); const username = (env.ADMIN_USERNAME || 'admin').toLowerCase();
    const bad = pwPolicy(env.ADMIN_PASSWORD, username); if (bad) { console.error('ADMIN_PASSWORD rejected:', bad); process.exit(1); }
    const c = { id: rid('c_', 8), code, name: env.COLLEGE_NAME || CFG.org, status: 'active', created: now(), subjects: [], perms: {} }; saveC(c);
    saveU({ id: rid('u_', 9), cid: c.id, username, name: env.ADMIN_NAME || 'Administrator', role: 'admin', dept: 'Examination cell', active: true, created: now(), pass: await hashPw(env.ADMIN_PASSWORD), mustChange: true });
    audit(null, `Created college ${c.name} (${code}) with admin ${username}`); say(`College ${code} created with admin "${username}".`);
  }
}
async function seedDemo() {
  say('DEMO_MODE=1 — creating sample accounts and results. Do not use demo mode in production.');
  let rs = 20261129; const rnd = () => (rs = (rs * 16807) % 2147483647) / 2147483647;
  const pw = { a: await hashPw('Admin@12345'), e: await hashPw('Exam@12345'), s: await hashPw('Student@123'), o: await hashPw('Owner@12345') };
  const mk = (o) => ({ active: true, created: now(), cid: 'c_sit', totp: seal(b32enc(crypto.randomBytes(20))), totpStep: 0, ...o });
  const logo = (bg, fg) => 'data:image/png;base64,' + demoLogo(bg, fg);
  saveC({ id: 'c_sit', code: 'SIT', name: 'Sahyadri Institute of Technology', short: 'SIT', type: 'Engineering', affiliation: 'Savitribai Phule Pune University', established: '1998', accreditation: 'NAAC A+, NBA', address: 'Survey No. 21, Hinjewadi Phase 2', city: 'Pune', state: 'Maharashtra', country: 'India', pincode: '411057', website: 'https://sit.example.edu.in', email: 'exam.cell@sit.example.edu.in', phone: '+91 20 4000 1234', contactPerson: 'Priya Nair', contactDesignation: 'Controller of Examinations', contactPhone: '+91 98220 12345', contactEmail: 'priya.nair@sit.example.edu.in', departments: ['CSE', 'IT', 'ENTC', 'Mechanical'], color: '#0a5d73', tagline: 'Excellence in engineering education', logo: logo([10, 93, 115], [255, 209, 102]), status: 'active', created: now(), maxStudents: 0, notes: 'Demo college', perms: {}, subjects: SUBJ.map(([n, code, y, sem]) => ({ code, name: n, year: y, sem, dept: 'CSE', cos: demoCos(code) })).concat([{ code: 'CS399', name: 'Programming Lab', year: 3, sem: 5, dept: 'CSE', cos: demoCos('CS399') }]) });
  saveC({ id: 'c_gce', code: 'GCE', name: 'Government College of Engineering, Nagpur', short: 'GCEN', type: 'Engineering', affiliation: 'RTM Nagpur University', established: '1984', accreditation: 'NAAC A', address: 'Civil Lines', city: 'Nagpur', state: 'Maharashtra', country: 'India', pincode: '440001', website: 'https://gce.example.ac.in', email: 'coe@gce.example.ac.in', phone: '+91 712 256 0000', contactPerson: 'Dr. Sunil Deshmukh', contactDesignation: 'Dean Academics', contactPhone: '+91 94220 54321', contactEmail: 'dean@gce.example.ac.in', departments: ['CSE', 'Civil', 'Electrical'], color: '#7a2e8e', tagline: 'Knowledge · Service · Integrity', logo: logo([122, 46, 142], [255, 255, 255]), status: 'active', created: now(), maxStudents: 500, notes: '', perms: {}, subjects: [{ code: 'CS201', name: 'Data Structures', year: 2, sem: 3, dept: 'CSE', cos: demoCos('CS201') }] });
  saveU({ id: 'u_owner', cid: null, username: 'owner', name: 'Yash Patil', role: 'super', dept: 'Platform', active: true, created: now(), totp: seal(b32enc(crypto.randomBytes(20))), totpStep: 0, pass: pw.o });
  saveU(mk({ id: 'u_admin', username: 'admin', name: 'Priya Nair', role: 'admin', dept: 'Examination cell', pass: pw.a }));
  saveU(mk({ id: 'u_rao', username: 'prof.rao', name: 'Dr. Meera Rao', role: 'examiner', dept: 'CSE', pass: pw.e }));
  saveU(mk({ id: 'u_khan', username: 'prof.khan', name: 'Dr. Imran Khan', role: 'examiner', dept: 'CSE', pass: pw.e }));
  const F = ['Aarav', 'Diya', 'Vihaan', 'Ananya', 'Arjun', 'Ishita', 'Kabir', 'Meera', 'Rohan', 'Saanvi', 'Aditya', 'Kavya', 'Reyansh', 'Tara', 'Dhruv', 'Nisha', 'Yash', 'Pooja', 'Karan', 'Riya', 'Neel', 'Sneha', 'Om', 'Zara'];
  const L = ['Sharma', 'Iyer', 'Patel', 'Reddy', 'Gupta', 'Das', 'Menon', 'Singh', 'Kulkarni', 'Bose', 'Joshi', 'Khan'];
  const ab = {};
  for (let y = 1; y <= 4; y++) for (let n = 1; n <= 12; n++) { const i = (y - 1) * 12 + n - 1, un = 's' + y + String(n).padStart(2, '0'); ab['u_' + un] = 0.32 + rnd() * 0.62; saveU(mk({ id: 'u_' + un, username: un, name: F[(i * 7 + y) % 24] + ' ' + L[(i * 5 + y) % 12], role: 'student', dept: 'CSE', year: y, sem: y * 2 - 1, extra: n === 12 ? 25 : 0, pass: pw.s })); }
  const T = now(), d0 = new Date(T); d0.setHours(10, 0, 0, 0); const base = d0.getTime();
  const ex = o => ({ id: rid('e_', 9), cid: 'c_sit', createdAt: T, duration: 60, window: 30, maxTabs: 3, onExceed: 'submit', camera: true, mic: true, fullscreen: true, shuffle: true, negative: 0, passPct: 40, showAnswers: true, release: 'instant', pick: 0, requireAdmit: false, accessCode: '', ipAllow: [], ...o });
  const dif = [0, .05, .12, .08, .03, .16, .1, .2]; const types = ['tab', 'tab', 'tab', 'noface', 'look', 'voice', 'fs', 'clip', 'keys', 'idle', 'multi', 'display'];
  SUBJ.forEach(([s, code, y, sem], k) => [['Mid-Sem', -120], ['End-Sem', -40]].forEach(([nm, off]) => {
    const e = ex({ title: `${s} — ${nm}`, subject: s, code, year: y, sem, start: base + (off + k * 3) * DAY, examinerId: k % 2 ? 'u_khan' : 'u_rao', negative: nm === 'End-Sem' ? .25 : 0, questions: bankQs(code) }); saveE(e);
    let copyFrom = null;
    for (const u of [...U.values()].filter(u => u.role === 'student' && u.year === y)) {
      if (rnd() < .06) continue;
      const answers = {}, times = {};
      for (const q of e.questions) { times[q.id] = Math.round((20 + rnd() * 70) * 1000); if (q.type === 'mcq') { const p = ab[u.id] * .92 + .06 - dif[k]; answers[q.id] = rnd() < p ? q.answer : (rnd() < .88 ? (q.answer + 1 + Math.floor(rnd() * 3)) % 4 : undefined); if (answers[q.id] === undefined) delete answers[q.id]; } else { const kk = q.keywords.filter(() => rnd() < ab[u.id] + .05); answers[q.id] = kk.length ? 'It relates to ' + kk.join(', ') + '.' : ''; } }
      if (code === 'CS301' && nm === 'End-Sem') { if (!copyFrom) copyFrom = answers; else if (u.username === 's307') Object.assign(answers, JSON.parse(JSON.stringify(copyFrom))); }
      const st = e.start + rnd() * 8 * MIN; const nv = rnd() < (0.75 - ab[u.id] * .5) ? Math.floor(rnd() * rnd() * 7) + 1 : 0; const vi = [];
      for (let j = 0; j < nv; j++) vi.push({ t: st + rnd() * 50 * MIN, type: types[Math.floor(rnd() * types.length)], detail: 'Recorded automatically' });
      vi.sort((p, q) => p.t - q.t);
      const a = { id: rid('a_', 9), examId: e.id, studentId: u.id, sid: '', created: st, startedAt: st, deadline: st + 60 * MIN, submittedAt: st + (28 + rnd() * 30) * MIN, order: e.questions.map(q => q.id), optOrder: {}, answers, flags: {}, times, violations: vi, extended: 0, cmds: [] };
      a.status = vi.filter(v => v.type === 'tab').length > e.maxTabs ? 'auto-submitted' : 'submitted';
      grade(a); a.review = integ(vi) < 70 ? null : { verdict: 'cleared', note: '', grades: {}, by: e.examinerId, byName: (U.get(e.examinerId) || {}).name, at: a.submittedAt + DAY }; grade(a); a.cert = signCert(a); saveA(a, true);
    }
  }));
  U.get('u_rao').perms = { terminate: true }; saveU(U.get('u_rao'));
  saveE(ex({ proctors: ['u_khan'], title: 'Database Systems — Quiz 3', subject: 'Database Systems', code: 'CS301', year: 3, sem: 5, start: T - 10 * MIN, window: 7 * 24 * 60, duration: 30, examinerId: 'u_rao', questions: bankQs('CS301') }));
  saveE(ex({ title: 'Database Systems — Proctored Quiz 4 (lobby + access code)', subject: 'Database Systems', code: 'CS301', year: 3, sem: 5, start: T - 5 * MIN, window: 7 * 24 * 60, duration: 20, maxTabs: 1, examinerId: 'u_rao', requireAdmit: true, accessCode: 'DBMS-4421', pick: 5, release: 'after-review', roomScan: 'checkin', screen: true, questions: bankQs('CS301') }));
  saveE(ex({ title: 'Programming Lab — Mixed Paper (objective + subjective + code)', subject: 'Programming Lab', code: 'CS399', year: 3, sem: 5, start: T - 8 * MIN, window: 7 * 24 * 60, duration: 45, maxTabs: 2, examinerId: 'u_rao', matchPct: 80, codePct: 80, belowMatch: 'partial', questions: mixedPaper() }));
  saveE(ex({ title: 'Operating Systems — Quiz 2', subject: 'Operating Systems', code: 'CS302', year: 3, sem: 6, start: base + DAY + 4 * 3600e3, duration: 30, maxTabs: 2, examinerId: 'u_khan', questions: bankQs('CS302') }));
  saveE(ex({ title: 'Computer Networks — End-Sem', subject: 'Computer Networks', code: 'CS401', year: 4, sem: 7, start: base + 5 * DAY, duration: 90, maxTabs: 1, negative: .25, examinerId: 'u_rao', questions: bankQs('CS401') }));
  /* question banks with Bloom's level, CO and PO for every question */
  for (const [code, b] of Object.entries(BANK)) {
    b.m.forEach(([t, o, ans], i) => saveB({ id: rid('qb', 8), cid: 'c_sit', subject: code, type: 'mcq', text: t, options: o.slice(), answer: ans, marks: 2, section: 'Part A', bloom: ['L1', 'L2', 'L3', 'L2'][i % 4], co: 'CO' + (1 + i % 3), po: ['PO1', ...(i % 2 ? ['PO2'] : [])], difficulty: ['Easy', 'Medium', 'Medium', 'Hard'][i % 4], topic: 'Unit ' + (1 + i % 3), by: 'u_rao', byName: 'Dr. Meera Rao', created: T, src: 'demo' }));
    b.s.forEach(([t, k]) => saveB({ id: rid('qb', 8), cid: 'c_sit', subject: code, type: 'short', text: t, keywords: k.slice(), model: MODELS[code] || '', marks: 5, section: 'Part B', bloom: 'L2', co: 'CO2', po: ['PO1', 'PO2'], difficulty: 'Medium', topic: 'Unit 2', by: 'u_rao', byName: 'Dr. Meera Rao', created: T, src: 'demo' }));
  }
  for (const [t, o, ans, bl, co, df, un] of DBMS_EXTRA) saveB({ id: rid('qb', 8), cid: 'c_sit', subject: 'CS301', type: 'mcq', text: t, options: o, answer: ans, marks: 1, section: 'Part A', bloom: bl, co, po: co === 'CO3' ? ['PO2', 'PO3'] : ['PO1'], difficulty: df, topic: un, by: 'u_khan', byName: 'Dr. Imran Khan', created: T, src: 'DBMS_bank.xlsx' });
  for (const q of mixedPaper()) { const { id, ...rest } = q; saveB({ ...rest, id: rid('qb', 8), cid: 'c_sit', subject: 'CS399', bloom: q.type === 'code' ? 'L3' : q.type === 'short' ? 'L2' : 'L1', co: q.type === 'code' ? 'CO3' : 'CO1', po: q.type === 'code' ? ['PO3', 'PO5'] : ['PO1'], difficulty: q.type === 'code' ? 'Hard' : 'Easy', topic: q.section, by: 'u_rao', byName: 'Dr. Meera Rao', created: T, src: 'demo' }); }
  saveE(ex({ title: 'Database Systems — Unit Test (random paper for every student)', subject: 'Database Systems', code: 'CS301', year: 3, sem: 5, start: T - 3 * MIN, window: 7 * 24 * 60, duration: 25, maxTabs: 2, examinerId: 'u_khan', questions: [], draw: [{ subject: 'CS301', count: 6, section: 'Part A — Objective', marks: 0, types: ['mcq'], blooms: [], cos: [], diffs: [], topics: [] }, { subject: 'CS301', count: 1, section: 'Part B — Subjective', marks: 0, types: ['short'], blooms: [], cos: [], diffs: [], topics: [] }] }));
  /* a second college — completely separate accounts, exams and question bank */
  saveU(mk({ id: 'u_gadmin', cid: 'c_gce', username: 'admin', name: 'Dr. Sunil Deshmukh', role: 'admin', dept: 'Examination cell', pass: pw.a }));
  saveU(mk({ id: 'u_patil', cid: 'c_gce', username: 'prof.patil', name: 'Prof. Anjali Patil', role: 'examiner', dept: 'CSE', pass: pw.e }));
  for (let n = 1; n <= 6; n++) saveU(mk({ id: 'u_g20' + n, cid: 'c_gce', username: 'g20' + n, name: F[(n * 5) % 24] + ' ' + L[(n * 7) % 12], role: 'student', dept: 'CSE', year: 2, sem: 3, pass: pw.s }));
  BANK.CS201.m.forEach(([t, o, ans], i) => saveB({ id: rid('qb', 8), cid: 'c_gce', subject: 'CS201', type: 'mcq', text: t, options: o.slice(), answer: ans, marks: 2, section: 'Part A', bloom: ['L1', 'L2', 'L3', 'L2'][i % 4], co: 'CO' + (1 + i % 2), po: ['PO1'], difficulty: 'Medium', topic: 'Unit 1', by: 'u_patil', byName: 'Prof. Anjali Patil', created: T, src: 'demo' }));
  saveE({ ...ex({ title: 'Data Structures — Class Test 1', subject: 'Data Structures', code: 'CS201', year: 2, sem: 3, start: T - 5 * MIN, window: 7 * 24 * 60, duration: 20, examinerId: 'u_patil', questions: bankQs('CS201') }), cid: 'c_gce' });
  audit(null, 'Demo data created');
}
function demoCos(code) { const n = { CS399: ['Write correct programs for given problems', 'Explain program behaviour', 'Implement and test algorithms'] }[code] || ['Recall the core concepts', 'Explain the working of key techniques', 'Apply the techniques to solve problems']; return n.map((st, i) => ({ co: 'CO' + (i + 1), statement: st, map: i === 0 ? { PO1: 3, PO2: 1 } : i === 1 ? { PO1: 2, PO2: 3 } : { PO2: 2, PO3: 3, PO5: 2 }, target: 60 })); }
/* a tiny round crest, drawn as PNG without any library */
function demoLogo(bg, fg) {
  const W = 96, raw = Buffer.alloc((W * 4 + 1) * W);
  for (let y = 0; y < W; y++) { raw[y * (W * 4 + 1)] = 0; for (let x = 0; x < W; x++) { const d = Math.hypot(x - 47.5, y - 47.5), o = y * (W * 4 + 1) + 1 + x * 4; const inBook = Math.abs(x - 47.5) < 22 && y > 34 && y < 64 && Math.abs(Math.abs(x - 47.5) - 11) < 10 && !(Math.abs(x - 47.5) < 1.5); const c = d > 47 ? null : d > 42 ? fg : (inBook || (d > 30 && d < 33)) ? fg : bg; if (c) { raw[o] = c[0]; raw[o + 1] = c[1]; raw[o + 2] = c[2]; raw[o + 3] = 255; } } }
  const crc = b => { let c = ~0; for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = c & 1 ? (c >>> 1) ^ 0xedb88320 : c >>> 1; } return ~c >>> 0; };
  const chunk = (t, d) => { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t), d]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(td)); return Buffer.concat([l, td, c]); };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(W, 0); ihdr.writeUInt32BE(W, 4); ihdr[8] = 8; ihdr[9] = 6;
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', ihdr), chunk('IDAT', require('node:zlib').deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]).toString('base64');
}
const DBMS_EXTRA = [
  ['Which normal form removes partial dependency?', ['1NF', '2NF', '3NF', 'BCNF'], 1, 'L2', 'CO1', 'Medium', 'Unit 2'],
  ['Which normal form removes transitive dependency?', ['1NF', '2NF', '3NF', '4NF'], 2, 'L2', 'CO1', 'Medium', 'Unit 2'],
  ['A relation is in 1NF when every attribute is', ['atomic', 'a key', 'numeric', 'indexed'], 0, 'L1', 'CO1', 'Easy', 'Unit 2'],
  ['Which join returns all rows of the left table?', ['INNER JOIN', 'LEFT OUTER JOIN', 'CROSS JOIN', 'SELF JOIN'], 1, 'L1', 'CO2', 'Easy', 'Unit 3'],
  ['GROUP BY is usually used together with', ['ORDER BY only', 'aggregate functions', 'DROP', 'GRANT'], 1, 'L2', 'CO2', 'Easy', 'Unit 3'],
  ['HAVING filters', ['rows before grouping', 'groups after aggregation', 'columns', 'indexes'], 1, 'L2', 'CO2', 'Medium', 'Unit 3'],
  ['A table has 4 rows and another has 5. Their CROSS JOIN has how many rows?', ['9', '20', '5', '4'], 1, 'L3', 'CO2', 'Medium', 'Unit 3'],
  ['Which isolation problem does a dirty read describe?', ['Reading uncommitted data', 'Lost index', 'Deadlock', 'Phantom table'], 0, 'L2', 'CO3', 'Medium', 'Unit 4'],
  ['Two-phase locking guarantees', ['deadlock freedom', 'conflict serializability', 'no rollback', 'faster reads'], 1, 'L4', 'CO3', 'Hard', 'Unit 4'],
  ['A wait-for graph with a cycle means', ['a deadlock', 'starvation only', 'no conflict', 'a committed transaction'], 0, 'L4', 'CO3', 'Hard', 'Unit 4'],
  ['Write-ahead logging writes the log record', ['after the data page', 'before the data page', 'only on commit', 'never'], 1, 'L2', 'CO3', 'Medium', 'Unit 5'],
  ['Which index suits range queries best?', ['Hash index', 'B+ tree', 'Bitmap only', 'No index'], 1, 'L5', 'CO3', 'Hard', 'Unit 5'],
  ['An ER diagram diamond represents', ['an entity', 'an attribute', 'a relationship', 'a key'], 2, 'L1', 'CO1', 'Easy', 'Unit 1'],
  ['A weak entity is identified using', ['its own key only', 'the owner entity key', 'a foreign table', 'an index'], 1, 'L2', 'CO1', 'Medium', 'Unit 1'],
  ['Which SQL statement changes existing rows?', ['INSERT', 'UPDATE', 'ALTER', 'CREATE'], 1, 'L1', 'CO2', 'Easy', 'Unit 3'],
  ['Design choice: to store many-to-many relationships you need', ['one extra column', 'a junction table', 'a view', 'a trigger'], 1, 'L6', 'CO1', 'Hard', 'Unit 1'],
];

/* ------------------------------------------------------------------ start */
const server = http.createServer(async (req, res) => {
  const ip = clientIp(req);
  const isHttps = req.socket.encrypted || (CFG.trustProxy && req.headers['x-forwarded-proto'] === 'https');
  try {
    secHeaders(res, isHttps);
    if (!limit('ip:' + ip, 1200, 60e3)) return send(res, 429, { error: 'Too many requests.' });
    const url = new URL(req.url, 'http://local');
    if (url.pathname === '/healthz') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
    if (url.pathname.startsWith('/api/')) return await api(req, res, url, ip);
    return serveStatic(req, res, url.pathname);
  } catch (e) {
    if (e && e.status) { if (e.status === 413) res.setHeader('Connection', 'close'); return send(res, e.status, { error: e.msg, ...(e.extra || {}) }); }
    say('ERROR', e && e.stack || e);
    send(res, 500, { error: 'Something went wrong on the server.' });
  }
});
server.headersTimeout = 20e3; server.requestTimeout = 60e3; server.keepAliveTimeout = 10e3;
firstRun().then(() => { for (const a of A.values()) if (a.codePending) { CODEQ.push(a.id); } pumpCode(); }).then(() => server.listen(CFG.port, CFG.host, () => say(`ProctorX listening on http://${CFG.host}:${CFG.port}${CFG.demo ? ' (DEMO MODE)' : ''}`)));
function shutdown() { say('Shutting down…'); flush(); for (const c of streams) { try { c.res.end(); } catch { } } server.close(() => { db.close(); process.exit(0); }); setTimeout(() => process.exit(0), 5000).unref(); }
process.on('SIGTERM', shutdown); process.on('SIGINT', shutdown);
