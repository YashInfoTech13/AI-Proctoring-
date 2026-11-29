// Multi-college, question bank and per-student random papers. Runs against a fresh DEMO server.
// Usage: DEMO_MODE=1 DATA_DIR=/tmp/pxc PORT=8098 node --no-warnings server.js &   then   BASE=http://localhost:8098 QB_DIR=/tmp/qb node test/college-test.mjs
import fs from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const qb = require('../lib/qbank.js');
const BASE = process.env.BASE || 'http://localhost:8098';
const QB = process.env.QB_DIR || new URL('./fixtures', import.meta.url).pathname;
const JPEG = 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=';
let pass = 0, failN = 0;
const ok = (c, m) => { if (c) { pass++; console.log('  ✓', m); } else { failN++; console.log('  ✗', m); } };
class Client {
  constructor(ua) { this.jar = ''; this.csrf = ''; this.ua = ua; }
  async req(method, path, body, raw) {
    const h = { 'User-Agent': this.ua, ...(this.jar ? { Cookie: this.jar } : {}) };
    if (method !== 'GET') { h['Content-Type'] = 'application/json'; if (this.csrf) h['X-CSRF'] = this.csrf; }
    const r = await fetch(BASE + path, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
    const sc = r.headers.get('set-cookie'); if (sc) { const v = sc.split(';')[0]; this.jar = v.endsWith('=') ? '' : v; }
    if (raw) return { s: r.status, buf: Buffer.from(await r.arrayBuffer()), h: r.headers };
    let j = null; const t = await r.text(); try { j = JSON.parse(t); } catch { j = t; }
    return { s: r.status, j };
  }
  async login(u, p, college = '') {
    const a = await this.req('POST', '/api/login', { college, username: u, password: p }); if (a.s !== 200) return a;
    const c = await this.req('GET', '/api/demo/totp?ticket=' + a.j.ticket);
    const b = await this.req('POST', a.j.next === 'enroll' ? '/api/login/enroll' : '/api/login/totp', { ticket: a.j.ticket, code: c.j.code });
    if (b.s === 200) this.csrf = b.j.csrf; return b;
  }
  async stepup() { await new Promise(r => setTimeout(r, 31000 - Date.now() % 30000)); const c = await this.req('GET', '/api/demo/totp'); return this.req('POST', '/api/stepup', { code: c.j.code }); }
}
const b64 = f => fs.readFileSync(f).toString('base64');

console.log('Platform administrator');
const owner = new Client('owner');
ok((await owner.login('owner', 'Owner@12345')).s === 200, 'platform owner signs in without a college code');
let me = await owner.req('GET', '/api/me'); ok(me.j.platform === true && me.j.user.role === 'super', '/api/me marks the platform view');
let d = await owner.req('GET', '/api/data'); ok(d.s === 200 && d.j.platform.colleges.length === 2 && d.j.platform.totals.students > 40, 'platform overview lists every college with totals');
ok((await owner.req('POST', '/api/users', { username: 'x1', role: 'student', password: 'Student@12345' })).s === 403, 'college routes need a college to be opened first');
const cfg = await owner.req('GET', '/api/config'); ok(cfg.j.multi === true && cfg.j.brand === null, 'login page knows there are several colleges');
const cfg2 = await owner.req('GET', '/api/config?college=sit'); ok(cfg2.j.brand && cfg2.j.brand.name.startsWith('Sahyadri') && cfg2.j.brand.logo.startsWith('data:image/png'), 'branded login link ?college=SIT returns name and logo');

console.log('Create a college');
const LOGO = 'data:image/png;base64,' + fs.readFileSync(new URL('../public/favicon.svg', import.meta.url)).toString('base64');
const good = { code: 'tst', name: 'Test College of Science', type: 'Science', affiliation: 'Test University', established: '2001', address: '1 Main Road', city: 'Pune', state: 'MH', country: 'India', pincode: '411001', website: 'https://test.example.edu', email: 'office@test.example.edu', phone: '+91 20 1111 2222', contactPerson: 'Asha Rao', contactDesignation: 'Principal', contactPhone: '+91 99999 11111', contactEmail: 'asha@test.example.edu', departments: 'Physics, Chemistry', adminUsername: 'tadmin', adminName: 'T Admin', adminPassword: 'Scholar@2026x', adminEmail: 'tadmin@test.example.edu' };
ok((await owner.req('POST', '/api/colleges', { ...good, email: 'not-an-email' })).s === 400, 'bad email refused');
ok((await owner.req('POST', '/api/colleges', { ...good, code: 'SIT' })).s === 409, 'duplicate college code refused');
ok((await owner.req('POST', '/api/colleges', { ...good, logo: LOGO })).s === 400, 'logo must be PNG/JPEG (SVG refused)');
ok((await owner.req('POST', '/api/colleges', { ...good, adminPassword: 'short' })).s === 400, 'weak admin password refused');
const cr = await owner.req('POST', '/api/colleges', good); if (cr.s !== 200) console.log(cr);
ok(cr.s === 200 && cr.j.college.code === 'TST' && cr.j.college.departments.length === 2 && cr.j.admin.username === 'tadmin', 'college created with all its details and its first admin');
const tid = cr.j.college.id;

console.log('College admin');
const tadm = new Client('tadmin');
ok((await tadm.login('tadmin', 'Scholar@2026x')).s === 401, 'college admin cannot sign in without the college code (several colleges)');
ok((await tadm.login('tadmin', 'Scholar@2026x', 'TST')).s === 200, 'college admin signs in with code TST');
ok((await tadm.req('GET', '/api/data')).s === 423, 'must set a new password first');
ok((await tadm.req('POST', '/api/password', { old: 'Scholar@2026x', new: 'Scholar@2027y!' })).s === 200, 'password changed');
d = await tadm.req('GET', '/api/data'); ok(d.s === 200 && d.j.college.code === 'TST' && d.j.exams.length === 0 && d.j.users.every(u => u.cid === tid), 'new college starts empty and sees only its own accounts');
ok((await tadm.req('GET', '/api/colleges')).s === 403, 'college admin cannot see other colleges');
ok((await tadm.req('POST', '/api/users', { username: 'phy.prof', name: 'Prof P', role: 'examiner', password: 'Examiner@2026' })).s === 200, 'college admin creates an examiner in their college');
ok((await tadm.req('POST', '/api/users', { username: 'admin', name: 'Second admin', role: 'admin', password: 'Second#Pass2026' })).s === 200, 'username "admin" is free in this college even though SIT and GCE use it');
const up = await tadm.req('POST', '/api/college', { tagline: 'Science for all', code: 'HACK', status: 'suspended', name: 'Renamed' });
ok(up.s === 200 && up.j.college.tagline === 'Science for all' && up.j.college.code === 'TST' && up.j.college.status === 'active' && up.j.college.name === 'Test College of Science', 'college admin can edit contact/branding but not code, status or name');

console.log('Isolation between colleges');
const sit = new Client('sit-admin'); await sit.login('admin', 'Admin@12345', 'SIT');
const gce = new Client('gce-admin'); await gce.login('admin', 'Admin@12345', 'GCE');
const ds = (await sit.req('GET', '/api/data')).j, dg = (await gce.req('GET', '/api/data')).j;
ok(ds.me.id !== dg.me.id && ds.college.code === 'SIT' && dg.college.code === 'GCE', 'same username in two colleges is two different accounts');
ok(dg.exams.length === 1 && dg.exams.every(e => e.cid === 'c_gce') && !dg.users.some(u => u.cid !== 'c_gce'), 'GCE admin sees only GCE exams and users');
const sitAttempt = ds.attempts[0];
ok((await gce.req('GET', '/api/attempts/' + sitAttempt.id)).s === 404, "GCE admin cannot open a SIT student's attempt");
const sitStudent = ds.users.find(u => u.role === 'student');
ok((await gce.req('POST', `/api/users/${sitStudent.id}/active`, { active: false })).s === 404, 'GCE admin cannot disable a SIT account');
ok((await gce.req('GET', '/api/qbank')).j.items.every(q => q.subject === 'CS201'), 'question bank is per college');
const al = (await gce.req('GET', '/api/alerts')).j; ok(al.alerts.every(a => a.cid === 'c_gce'), 'alerts are per college');
const au = (await gce.req('GET', '/api/audit')).j.rows; ok(au.length > 0 && au.every(r => r.cid === 'c_gce' && r.action.startsWith('[GCE]')), 'audit log is per college and every entry is tagged with the college code');
const gstu = new Client('g201'); await gstu.login('g201', 'Student@123', 'GCE');
const gsd = (await gstu.req('GET', '/api/data')).j; ok(gsd.exams.length === 1 && gsd.college.code === 'GCE', 'GCE student sees only GCE exams');
const sitExam = ds.exams.find(e => e.year === 2);
ok(!sitExam || (await gstu.req('POST', `/api/exams/${sitExam.id}/checkin`, { photo: JPEG })).s === 404, 'GCE student cannot check in to a SIT exam of the same year');

console.log('Platform owner manages a college');
ok((await owner.req('POST', `/api/colleges/${tid}/enter`, {})).s === 200, 'owner opens TST');
me = await owner.req('GET', '/api/me'); ok(me.j.acting && me.j.user.role === 'admin' && me.j.college.code === 'TST', 'owner acts as admin inside the college');
const ou = await owner.req('POST', '/api/users', { username: 'stud1', name: 'Student One', role: 'student', year: 1, sem: 1, password: 'Student@12345' });
ok(ou.s === 200 && ou.j.user.cid === tid, 'owner creates a student in TST');
ok((await owner.req('POST', '/api/college', { name: 'Test College of Science & Arts' })).j.college.name === 'Test College of Science & Arts', 'owner can rename the college');
me = await owner.req('GET', '/api/me'); ok(me.j.user.role === 'admin' && me.j.platform, 'owner account itself is unchanged (still platform)');
await owner.req('POST', '/api/colleges/leave', {});
me = await owner.req('GET', '/api/me'); ok(me.j.user.role === 'super' && !me.j.acting, 'owner leaves the college view');

console.log('Suspend a college');
const sus = await owner.req('POST', '/api/colleges', { ...cr.j.college, id: tid, status: 'suspended', adminUsername: '' });
ok(sus.s === 403 && sus.j.stepup, 'suspending needs authenticator step-up');
await owner.stepup();
ok((await owner.req('POST', '/api/colleges', { ...cr.j.college, id: tid, status: 'suspended', adminUsername: '' })).s === 200, 'college suspended');
ok((await tadm.req('GET', '/api/data')).s === 403 || (await tadm.req('GET', '/api/data')).s === 401, "suspended college's sessions are closed");
ok((await new Client('x').login('tadmin', 'Scholar@2027y!', 'TST')).s === 403, 'suspended college cannot sign in');
ok((await owner.req('POST', '/api/colleges', { ...cr.j.college, id: tid, status: 'active', adminUsername: '' })).s === 200, 'reactivated');

console.log('Question bank');
const rao = new Client('rao'); await rao.login('prof.rao', 'Exam@12345', 'SIT');
const t1 = await rao.req('GET', '/api/qbank/template.xlsx?subject=CS301', null, true);
ok(t1.s === 200 && t1.buf.subarray(0, 2).toString() === 'PK' && /SIT_CS301_template\.xlsx/.test(t1.h.get('content-disposition')), 'branded Excel template downloads');
const sheets = require('../lib/ooxml.js').readXlsx(t1.buf);
ok(sheets[0].rows[0].includes('Sahyadri Institute of Technology') && sheets[0].rows[3].includes('CS301') && sheets.some(s => s.name === 'CO-PO Matrix'), 'template carries the college name, the subject and a CO-PO sheet');
ok(require('../lib/zip.js').readZip(t1.buf).has('xl/media/logo1.png'), 'college logo embedded in the Excel template');
const t2 = await rao.req('GET', '/api/qbank/template.docx?subject=CS301', null, true); ok(t2.s === 200 && require('../lib/zip.js').readZip(t2.buf).has('word/media/logo.png'), 'Word template with logo header downloads');
ok((await rao.req('GET', '/api/qbank/template.csv', null, true)).s === 200, 'CSV template downloads');
const before = (await rao.req('GET', '/api/qbank?subject=CS301')).j;
ok(before.items.length >= 20 && before.stats.bloom.L2 > 0 && before.subjects.find(s => s.code === 'CS301').cos.length === 3, 'bank lists items, Bloom stats and course outcomes');
if (QB && fs.existsSync(QB + '/filled.xlsx')) {
  for (const [f, n] of [['filled.xlsx', 7], ['filled.docx', 4], ['filled.pdf', 4]]) {
    const r = await rao.req('POST', '/api/qbank/upload', { filename: f, data: b64(QB + '/' + f), subject: 'CS301' });
    ok(r.s === 200 && r.j.items.length === n, `${f}: preview reads ${n} questions (${r.j.kind})`);
    if (f === 'filled.xlsx') ok(r.j.errors.length === 1 && /does not match any option/.test(r.j.errors[0].msgs[0]), '…and reports the broken row with a clear reason');
    const im = await rao.req('POST', '/api/qbank/import', { token: r.j.token, subject: 'CS301' });
    ok(im.s === 200 && im.j.imported + im.j.duplicates + im.j.failed.length === n, `${f}: imported ${im.j.imported}, duplicates ${im.j.duplicates}, rejected ${im.j.failed.length}`);
  }
  const again = await rao.req('POST', '/api/qbank/upload', { filename: 'filled.xlsx', data: b64(QB + '/filled.xlsx'), subject: 'CS301' });
  ok(again.j.items.every(i => i.dup), 'uploading the same file again marks every question as a duplicate');
  ok((await rao.req('POST', '/api/qbank/import', { token: again.j.token, subject: 'CS301' })).j.imported === 0, '…and nothing is imported twice');
} else console.log('  (skipping file uploads: set QB_DIR)');
ok((await rao.req('POST', '/api/qbank/upload', { filename: 'evil.exe', data: 'TVqQ' })).s === 400, 'other file types refused');
ok((await rao.req('POST', '/api/qbank/upload', { filename: 'x.pdf', data: Buffer.from('%PDF-1.4 nothing').toString('base64') })).s === 400, 'unreadable PDF gives a clear error');
const it = await rao.req('POST', '/api/qbank/item', { subject: 'CS301', type: 'mcq', text: 'Manual bank question?', options: ['a', 'b'], answer: 1, marks: 1, bloom: 'L4', co: 'CO2', po: 'PO1, PSO1', difficulty: 'Hard', topic: 'Unit 9' });
ok(it.s === 200 && it.j.item.bloom === 'L4' && it.j.item.po.includes('PSO1'), 'single question added by hand with Bloom/CO/PO');
const khan = new Client('khan'); await khan.login('prof.khan', 'Exam@12345', 'SIT');
ok((await khan.req('POST', '/api/qbank/item', { id: it.j.item.id, subject: 'CS301', type: 'mcq', text: 'hijack', options: ['a', 'b'], answer: 0 })).s === 403, "examiners cannot edit another examiner's question");
ok((await khan.req('GET', '/api/qbank/export.xlsx?subject=CS301', null, true)).s === 403, 'exporting the bank is a download: blocked without permission (admin alerted)');
const exp = await sit.req('GET', '/api/qbank/export.xlsx?subject=CS301', null, true);
const back = qb.parseFile('x.xlsx', exp.buf); ok(exp.s === 200 && back.questions.length >= before.items.length && back.cos.length === 3, 'admin exports the bank; the file re-imports cleanly with its CO-PO matrix');
ok((await rao.req('POST', '/api/qbank/delete', { ids: [it.j.item.id] })).j.deleted === 1, 'question deleted');

console.log('Random paper for every student');
const chk = await sit.req('POST', '/api/exams/draw-check', { draw: [{ subject: 'CS301', count: 5, types: ['mcq'] }, { subject: 'CS301', count: 999, types: ['short'] }] });
if (chk.s !== 200 || !chk.j.rules) console.log(JSON.stringify(chk).slice(0, 300));
ok(chk.s === 200 && !chk.j.rules[0].short && chk.j.rules[1].short && chk.j.samples[0].length > 0, 'availability check shows each rule and flags rules the bank cannot fill');
const base = { title: 'Bank draw test', subject: 'Database Systems', code: 'CS301', year: 3, sem: 5, start: Date.now() - 60e3, window: 120, duration: 20, maxTabs: 2, examinerId: ds.users.find(u => u.username === 'prof.rao').id, camera: false, practice: false, questions: [] };
ok((await sit.req('POST', '/api/exams', { ...base, draw: [{ subject: 'CS301', count: 999 }] })).s === 400, 'exam refused when a rule asks for more than the bank holds');
const exr = await sit.req('POST', '/api/exams', { ...base, draw: [{ subject: 'CS301', count: 6, types: ['mcq'], blooms: ['L1', 'L2'], section: 'Part A' }, { subject: 'CS301', count: 1, types: ['short'], section: 'Part B', marks: 10 }] });
ok(exr.s === 200 && exr.j.exam.draw.length === 2 && exr.j.exam.shuffle === true, 'exam saved with two draw rules; shuffle is on by default');
const papers = [];
for (const un of ['s301', 's302', 's303']) {
  const c = new Client(un); await c.login(un, 'Student@123', 'SIT');
  const ci = await c.req('POST', `/api/exams/${exr.j.exam.id}/checkin`, { fp: un });
  const bg = await c.req('POST', `/api/attempts/${ci.j.id}/begin`, {});
  papers.push({ c, aid: ci.j.id, paper: bg.j.paper || [] });
}
ok(papers.every(p => p.paper.length === 7), 'every student gets 7 questions (6 + 1)');
ok(papers.every(p => p.paper.slice(0, 6).every(q => q.type === 'mcq') && p.paper[6].type === 'short'), 'sections stay in order: Part A objective then Part B subjective');
const sets = papers.map(p => p.paper.map(q => q.id).sort().join());
ok(new Set(sets).size > 1, 'students receive different question sets from the bank');
ok(papers.every(p => p.paper.every(q => !('answer' in q))), 'drawn papers contain no answers');
const p0 = papers[0]; const q0 = p0.paper[0];
ok((await p0.c.req('POST', `/api/attempts/${p0.aid}/answer`, { qid: q0.id, value: q0.options[0].i })).s === 200, 'answering a drawn question works');
ok((await papers[1].c.req('POST', `/api/attempts/${papers[1].aid}/answer`, { qid: p0.paper.find(q => !papers[1].paper.some(x => x.id === q.id))?.id || 'none', value: 0 })).s === 400, "cannot answer a question that is only on someone else's paper");
const sub = await p0.c.req('POST', `/api/attempts/${p0.aid}/submit`, {}); ok(sub.s === 200, 'submit works');
const st = (await sit.req('GET', '/api/attempts/' + p0.aid)).j;
ok(st.attempt.qs && Object.keys(st.attempt.qs).length === 7 && st.attempt.max === Object.values(st.attempt.qs).reduce((s, q) => s + q.marks, 0) && Object.values(st.attempt.qs).find(q => q.type === 'short').marks === 10 && Object.values(st.attempt.qs).every(q => q.bloom && q.co), 'staff see the drawn questions with Bloom/CO; the rule mark override (10) is applied');

console.log(`\n${pass} passed, ${failN} failed`);
process.exit(failN ? 1 : 0);
