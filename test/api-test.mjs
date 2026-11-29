// Security + behaviour tests against a running DEMO server.
// Usage: DEMO_MODE=1 DATA_DIR=/tmp/pxtest PORT=8099 node --no-warnings server.js &   then   BASE=http://localhost:8099 node test/api-test.mjs
const BASE = process.env.BASE || 'http://localhost:8099';
const JPEG = 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=';
let pass = 0, failN = 0;
const ok = (c, m) => { if (c) { pass++; console.log('  ✓', m); } else { failN++; console.log('  ✗', m); } };
const sleep = ms => new Promise(r => setTimeout(r, ms));
class Client {
  constructor(ua = 'test-agent') { this.jar = ''; this.csrf = ''; this.ua = ua; }
  async req(method, path, body, extra = {}) {
    const h = { 'User-Agent': this.ua, ...(this.jar ? { Cookie: this.jar } : {}), ...extra };
    if (method !== 'GET') { h['Content-Type'] = 'application/json'; if (this.csrf && !('X-CSRF' in extra)) h['X-CSRF'] = this.csrf; }
    const r = await fetch(BASE + path, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
    const sc = r.headers.get('set-cookie'); if (sc) { const v = sc.split(';')[0]; this.jar = v.endsWith('=') ? '' : v; }
    let j = null; const t = await r.text(); try { j = JSON.parse(t); } catch { j = t; }
    return { s: r.status, j, h: r.headers };
  }
  async login(u, p, col) {
    const a = await this.req('POST', '/api/login', { college: col ?? (u === 'owner' ? '' : 'SIT'), username: u, password: p }); if (a.s !== 200) return a;
    const c = await this.req('GET', '/api/demo/totp?ticket=' + a.j.ticket);
    const b = await this.req('POST', a.j.next === 'enroll' ? '/api/login/enroll' : '/api/login/totp', { ticket: a.j.ticket, code: c.j.code });
    if (b.s === 200) this.csrf = b.j.csrf; return b;
  }
  async stepup() { const c = await this.req('GET', '/api/demo/totp'); return this.req('POST', '/api/stepup', { code: c.j.code }); }
}

async function practice(c) { const g = await c.req('GET', '/api/practice'); const answers = {}; for (const q of g.j.questions) answers[q.id] = 0; return { g, r: await c.req('POST', '/api/practice/' + g.j.id, { answers, tabs: 0 }) }; }
console.log('Authentication');
const admin = new Client('admin-browser');
ok((await admin.req('POST', '/api/login', { college: 'SIT', username: 'admin', password: 'wrong-password1' })).s === 401, 'wrong password refused with a generic message');
ok((await admin.login('admin', 'Admin@12345')).s === 200, 'admin signs in with password + TOTP');
ok(admin.jar.startsWith('__Host-px='), 'session cookie is __Host- prefixed');
const me = await admin.req('GET', '/api/me'); ok(me.s === 200 && me.j.user.role === 'admin', '/api/me works with the session');
ok((await admin.req('POST', '/api/presence', { view: 'x' }, { 'X-CSRF': 'forged' })).s === 403, 'request with a forged CSRF token is refused');
ok((await admin.req('POST', '/api/presence', { view: 'x' }, { Origin: 'https://evil.example' })).s === 403, 'cross-origin POST is refused');
const stolen = new Client('attacker-browser'); stolen.jar = admin.jar; stolen.csrf = admin.csrf;
ok((await stolen.req('GET', '/api/me')).s === 401, 'stolen cookie from a different browser is rejected and the session is killed');
ok((await admin.req('GET', '/api/me')).s === 401, '…and the victim session is now closed too (forces re-login)');
await admin.login('admin', 'Admin@12345');

console.log('TOTP replay');
const t1 = new Client('replay');
const st1 = await t1.req('POST', '/api/login', { college: 'SIT', username: 'prof.khan', password: 'Exam@12345' });
const code = (await t1.req('GET', '/api/demo/totp?ticket=' + st1.j.ticket)).j.code;
ok((await t1.req('POST', '/api/login/totp', { ticket: st1.j.ticket, code })).s === 200, 'first use of a code works');
const t2 = new Client('replay2'); const st2 = await t2.req('POST', '/api/login', { college: 'SIT', username: 'prof.khan', password: 'Exam@12345' });
ok((await t2.req('POST', '/api/login/totp', { ticket: st2.j.ticket, code })).s === 401, 'the same code cannot be used twice');

console.log('Brute-force lockout');
const bf = new Client('bf');
for (let i = 0; i < 5; i++) await bf.req('POST', '/api/login', { college: 'SIT', username: 's410', password: 'nope-nope-' + i });
const locked = await bf.req('POST', '/api/login', { college: 'SIT', username: 's410', password: 'Student@123' });
ok(locked.s === 423 || locked.s === 429, 'account locks after 5 failures, even with the right password');

console.log('Role isolation');
const stu = new Client('student-browser');
ok((await stu.login('s301', 'Student@123')).s === 200, 'student signs in');
const sd = await stu.req('GET', '/api/data');
ok(sd.s === 200 && sd.j.exams.length && sd.j.exams.every(e => !('questions' in e) && !('accessCode' in e)), 'student data has no questions, keys or access codes');
ok(!('users' in sd.j), 'student cannot see the account list');
ok((await stu.req('GET', '/api/audit')).s === 403, 'student cannot read the audit log');
ok((await stu.req('POST', '/api/users', { username: 'hacker', name: 'x', role: 'admin', password: 'Password123x' })).s === 403, 'student cannot create accounts');
const other = (await admin.req('GET', '/api/data')).j.attempts.find(a => a.studentId !== 'u_s301');
ok((await stu.req('GET', '/api/attempts/' + other.id)).s === 404, "student cannot open someone else's attempt");
const examiner = new Client('exam-browser'); await examiner.login('prof.rao', 'Exam@12345');
const ed = await examiner.req('GET', '/api/data');
ok(ed.j.exams.every(e => e.examinerId === 'u_rao'), 'examiner only sees their own exams');
ok((await examiner.req('POST', '/api/exams/' + (await admin.req('GET', '/api/data')).j.exams[0].id + '/delete', {})).s === 403, 'examiner cannot delete exams');

console.log('Sitting an exam');
const quiz = sd.j.exams.find(e => e.title.includes('Quiz 3'));
const np = await stu.req('POST', `/api/exams/${quiz.id}/checkin`, { fp: 'abc', photo: JPEG });
ok(np.s === 409 && np.j.needPractice, 'the real exam is refused until the practice round is done');
const pr = await practice(stu);
ok(pr.g.j.questions.length >= 2 && pr.g.j.questions.length <= 5, `practice round has 2–5 questions (${pr.g.j.questions.length})`);
ok(pr.g.j.questions.every(q => !('answer' in q)), 'practice answers are not sent to the browser');
ok(pr.r.s === 200 && pr.r.j.total === pr.g.j.questions.length && pr.r.j.review.every(q => 'answer' in q), 'practice is graded on the server with a review');
ok((await stu.req('POST', '/api/practice/' + pr.g.j.id, { answers: {} })).s === 404, 'a practice round cannot be submitted twice');
ok((await stu.req('POST', `/api/exams/${quiz.id}/checkin`, { fp: 'abc' })).s === 400, 'check-in without a camera photo is refused');
let s = await stu.req('POST', `/api/exams/${quiz.id}/checkin`, { fp: 'abc', photo: JPEG, cam: true, preflight: { score: 96, checks: { cam: 'ok', mic: 'ok', evil: '<script>' }, ms: 40, kbps: 900 } });
ok(s.s === 200 && s.j.status === 'ready', 'check-in works');
const aid = s.j.id;
s = await stu.req('POST', `/api/attempts/${aid}/begin`, {});
ok(s.s === 200 && s.j.status === 'in-progress' && s.j.paper.length > 0, 'exam begins; server sets the deadline');
ok(s.j.paper.every(q => !('answer' in q) && !('keywords' in q)), 'paper sent to the browser contains no answers or marking keywords');
const pfl = (await admin.req('GET', '/api/attempts/' + aid)).j.attempt.preflight;
ok(!!(pfl && pfl.score === 96 && pfl.checks.cam === 'ok' && pfl.checks.evil === undefined && pfl.practice), 'readiness report (with practice result) is saved for the proctor, junk values dropped');
const mcq = s.j.paper.find(q => q.type === 'mcq');
ok((await stu.req('POST', `/api/attempts/${aid}/answer`, { qid: mcq.id, value: 99 })).s === 400, 'invalid option index is refused');
ok((await stu.req('POST', `/api/attempts/${aid}/answer`, { qid: 'q_fake', value: 1 })).s === 400, 'answer to a question not on your paper is refused');
ok((await stu.req('POST', `/api/attempts/${aid}/answer`, { qid: mcq.id, value: mcq.options[0].i, ms: 9000 })).s === 200, 'valid answer saved');
await stu.req('POST', `/api/attempts/${aid}/heartbeat`, { cam: true });
const thief = new Client('second-laptop');
ok((await thief.login('s301', 'Student@123')).s === 409, 'signing in on a second device while the exam is live there is blocked');
const evs = (await admin.req('GET', '/api/attempts/' + aid)).j.attempt.violations.map(v => v.type);
ok(evs.includes('device'), 'the blocked sign-in is recorded on the attempt for the proctor');
await sleep(31000);
ok((await thief.login('s301', 'Student@123')).s === 200 && (await stu.req('GET', '/api/me')).s === 401, 'once the first device has been silent 30 s, a new sign-in works and closes the old session');
const rs = await thief.req('POST', `/api/exams/${quiz.id}/checkin`, { fp: 'other', photo: JPEG, cam: true });
ok(rs.s === 200 && rs.j.status === 'in-progress', 'after the first device goes silent for 30 s, the attempt can resume on the new device (logged)');
for (let i = 1; i <= 3; i++) { const r = await thief.req('POST', `/api/attempts/${aid}/event`, { type: 'tab', detail: 'test' }); ok(r.j.tabsUsed === i && r.j.status === 'in-progress', `tab switch ${i} of 3 counted by the server`); await sleep(1600); }
const last = await thief.req('POST', `/api/attempts/${aid}/event`, { type: 'tab', detail: 'test' });
ok(last.j.status === 'auto-submitted', '4th tab switch auto-submits on the server');
ok((await thief.req('POST', `/api/attempts/${aid}/answer`, { qid: mcq.id, value: mcq.options[1].i })).s === 409, 'no answers accepted after submission');
ok((await thief.req('POST', `/api/exams/${quiz.id}/checkin`, { fp: 'x', photo: JPEG })).s === 409, 'cannot re-take a submitted exam');

console.log('Lobby + access code');
const q4 = sd.j.exams.find(e => e.title.includes('Quiz 4'));
const st5 = new Client('s305'); await st5.login('s305', 'Student@123'); await practice(st5);
ok((await st5.req('POST', `/api/exams/${q4.id}/checkin`, { accessCode: 'WRONG', fp: 'a', photo: JPEG })).s === 403, 'wrong access code refused');
const lb = await st5.req('POST', `/api/exams/${q4.id}/checkin`, { accessCode: 'DBMS-4421', fp: 'a', photo: JPEG, cam: true });
ok(lb.s === 200 && lb.j.status === 'lobby', 'right code puts the candidate in the lobby');
ok((await st5.req('POST', `/api/attempts/${lb.j.id}/begin`, {})).s === 409, 'cannot begin before the proctor admits');
ok((await examiner.req('POST', '/api/proctor', { id: lb.j.id, cmd: 'admit' })).s === 200, 'examiner admits the candidate');
const hb = await st5.req('POST', `/api/attempts/${lb.j.id}/heartbeat`, { cam: true });
ok(hb.j.status === 'ready' && hb.j.cmds.some(c => c.t === 'admit'), 'heartbeat tells the candidate they were admitted');
const nb = await st5.req('POST', `/api/attempts/${lb.j.id}/begin`, {});
ok(nb.s === 409 && nb.j.needScan, 'cannot start before the required check-in room scan');
ok((await st5.req('POST', `/api/attempts/${lb.j.id}/roomscan`, { scanId: 'checkin', frames: Array(10).fill(JPEG) })).s === 200, 'check-in room scan accepted');
const b5 = await st5.req('POST', `/api/attempts/${lb.j.id}/begin`, {});
ok(b5.j.paper.length === 5, 'question pool: exactly 5 questions drawn for this candidate');
await st5.req('POST', `/api/attempts/${lb.j.id}/submit`, {});
const res5 = await st5.req('GET', '/api/data');
ok(res5.j.attempts.find(a => a.id === lb.j.id).pending === true, 'marks are held until review when the exam says so');

console.log('Step-up, impersonation, audit, certificates');
const exams = (await admin.req('GET', '/api/data')).j.exams;
const del = await admin.req('POST', `/api/exams/${exams.find(e => e.title.includes('Networks — End')).id}/delete`, {});
ok(del.s === 403 && del.j.stepup, 'deleting an exam requires a fresh authenticator code');
ok((await admin.stepup()).s === 200, 'step-up with TOTP works');
ok((await admin.req('POST', '/api/impersonate/u_s302', {})).s === 200, 'admin opens a student account');
const imp = await admin.req('GET', '/api/data'); ok(imp.j.me.username === 's302', '…sees exactly what the student sees');
ok((await admin.req('POST', '/api/password', { old: 'x', new: 'y' })).s === 403, '…but cannot change anything (read-only)');
await admin.req('POST', '/api/impersonate-stop', {});
const col = await examiner.req('GET', `/api/exams/${ed.j.exams.find(e => e.title === 'Database Systems — End-Sem').id}/collusion`);
ok(col.j.pairs.some(p => /./.test(p.an) && p.score >= 60), 'collusion scan flags the planted copied pair');
const ver = await admin.req('GET', '/api/audit/verify'); ok(ver.j.ok && ver.j.count > 10, `audit hash chain verifies (${ver.j.count} entries)`);
const anyCert = (await admin.req('GET', '/api/data')).j.attempts.find(a => a.cert).cert;
const vr = await new Client().req('GET', '/api/verify?code=' + anyCert); ok(vr.j.valid === true, 'public certificate check confirms a genuine result');
ok((await new Client().req('GET', '/api/verify?code=AAAAA-BBBBB-CCCCC-DDDDD')).j.valid === false, 'made-up certificate code is rejected');
ok((await new Client().req('GET', '/api/demo/totp')).s === 404, 'demo code endpoint does not leak anything without a ticket/session');

console.log('Live window, room scan, camera warnings, end permission');
const s3 = new Client('s303'); await s3.login('s303', 'Student@123'); await practice(s3);
const c3 = await s3.req('POST', `/api/exams/${quiz.id}/checkin`, { fp: 'z', photo: JPEG, cam: true }); const a3 = c3.j.id;
await s3.req('POST', `/api/attempts/${a3}/begin`, {});
ok((await examiner.req('POST', '/api/proctor', { id: a3, cmd: 'watch' })).s === 200, 'proctor opens the candidate’s live window');
let hb3 = await s3.req('POST', `/api/attempts/${a3}/heartbeat`, { frame: JPEG, screen: JPEG, ui: { q: 2, qid: 'x', focus: true, fs: true } });
ok(hb3.j.fast === true, 'the candidate’s browser switches to 1-second updates while watched');
ok((await examiner.req('GET', '/api/live')).j.live.find(x => x.id === a3).screen, 'proctor receives the candidate’s screen while watching');
ok((await examiner.req('POST', '/api/proctor', { id: a3, cmd: 'roomscan' })).s === 200, 'proctor asks for a room scan');
hb3 = await s3.req('POST', `/api/attempts/${a3}/heartbeat`, { frame: JPEG });
ok(!!hb3.j.scanReq, 'the candidate is told to scan their room');
ok((await s3.req('POST', `/api/attempts/${a3}/roomscan`, { scanId: hb3.j.scanReq, frames: Array(4).fill(JPEG) })).s === 400, 'a too-short room scan is refused');
const up = await s3.req('POST', `/api/attempts/${a3}/roomscan`, { scanId: hb3.j.scanReq, frames: Array(12).fill(JPEG) });
ok(up.s === 200 && up.j.extraSec >= 0, 'room scan uploads and the time it took is added back');
ok((await examiner.req('GET', '/api/scans')).j.scans.some(x => x.attemptId === a3 && x.frames.length === 12), 'the scan appears in the Room scans tab with every frame');
ok((await s3.req('POST', `/api/attempts/${a3}/roomscan`, { scanId: hb3.j.scanReq, frames: Array(12).fill(JPEG) })).s === 409, 'the same scan cannot be uploaded twice');
const khan = new Client('khan-browser'); await khan.login('prof.khan', 'Exam@12345');
ok((await khan.req('GET', '/api/live')).j.live.some(x => x.id === a3), 'a co-proctor can watch the exam too');
ok((await khan.req('POST', '/api/proctor', { id: a3, cmd: 'terminate' })).s === 403, 'a proctor without the “end exam” permission cannot close an exam');
let cw;
for (const t of ['nocam', 'cam', 'frozen']) cw = await s3.req('POST', `/api/attempts/${a3}/event`, { type: t, detail: 'test' });
ok(cw.j.status === 'in-progress' && cw.j.camMisses === 3 && cw.j.camLimit === 3, 'three camera warnings are counted and shown (limit set by admin: 3)');
cw = await s3.req('POST', `/api/attempts/${a3}/event`, { type: 'noface', detail: 'test' });
ok(cw.j.status === 'auto-submitted' && /Camera/.test(cw.j.endReason), 'the 4th camera problem closes the exam automatically');

console.log('Permissions and downloads');
ok((await examiner.req('GET', '/api/export.csv')).s === 403, 'examiner without the download permission cannot download results');
ok((await s3.req('POST', '/api/security/attempt', { kind: 'print', where: 'results' })).s === 200, 'a student print attempt is reported');
const al = await admin.req('GET', '/api/alerts');
ok(al.j.alerts.some(a => a.kind === 'download' && /Meera Rao/.test(a.text)), 'admin is alerted about the blocked examiner download');
ok(al.j.alerts.some(a => /tried to print/.test(a.text)), 'admin is alerted about the student print attempt');
ok((await examiner.req('POST', '/api/exams', { title: 'x', questions: [] })).s === 403, 'examiner cannot schedule exams unless the admin allows it');
await admin.stepup();
ok((await admin.req('POST', '/api/users/u_rao/perms', { overrides: { terminate: true, download: true } })).s === 200, 'admin grants one examiner the download permission');
ok((await examiner.req('GET', '/api/export.csv')).s === 200, '…and that examiner can now download');
const pd = (await admin.req('GET', '/api/perms')).j;
ok((await admin.req('POST', '/api/perms', { defaults: { ...pd.defaults, monitor: false } })).s === 200, 'admin turns off the live monitor for all examiners');
ok((await khan.req('GET', '/api/live')).s === 403, '…which takes effect immediately');
await admin.req('POST', '/api/perms', { defaults: pd.defaults });
ok((await new Client('anon').req('GET', '/api/perms')).s === 401, 'permission settings need an admin session');

console.log('Mixed paper: objective + subjective + programming');
const s10 = new Client('s310'); await s10.login('s310', 'Student@123'); await practice(s10);
const mixedEx = (await s10.req('GET', '/api/data')).j.exams.find(e => e.title.startsWith('Programming Lab'));
let m1 = await s10.req('POST', `/api/exams/${mixedEx.id}/checkin`, { fp: 'm', photo: JPEG, cam: true }); m1 = await s10.req('POST', `/api/attempts/${m1.j.id}/begin`, {});
const mid = m1.j.id, P = m1.j.paper; const byT = t => P.filter(q => q.type === t);
ok(['mcq', 'msq', 'tf', 'num', 'fill', 'short', 'code'].every(t => byT(t).length), 'one paper holds all seven question types');
ok(JSON.stringify(P).match(/"(answer|answers|accepted|model|tol|keywords)"/) === null, 'no answers, model answers or marking keys are sent to the student');
ok(byT('code').every(q => q.samples.length && q.hiddenCount > 0 && !q.tests), 'programming questions show sample tests only — hidden tests stay on the server');
ok(P.map(q => q.section).join('|').indexOf('Part A') < P.map(q => q.section).join('|').indexOf('Part C'), 'questions stay grouped by section');
const pyQ = byT('code').find(q => q.lang === 'python'), cQ = byT('code').find(q => q.lang === 'c');
let run = await s10.req('POST', `/api/attempts/${mid}/run`, { qid: pyQ.id, code: 'n=int(input())\nv=list(map(int,input().split()))\nprint(sum(v))\nprint(max(v))' });
ok(run.s === 200 && run.j.compile.ok && run.j.passed === run.j.total, `Run button: correct Python passes the sample tests (${run.j.passed}/${run.j.total})`);
await sleep(2600);
run = await s10.req('POST', `/api/attempts/${mid}/run`, { qid: pyQ.id, code: 'print(input()[::-1])', custom: 'hello' });
ok(run.j.custom && run.j.results[0].got.trim() === 'olleh', 'Run with custom input shows the program output');
await sleep(2600);
run = await s10.req('POST', `/api/attempts/${mid}/run`, { qid: cQ.id, code: 'int main(){while(1);}' });
ok(run.j.results.every(r => r.status === 'timeout'), 'an infinite loop is stopped by the time limit');
await sleep(2600); const rr = await Promise.all([s10.req('POST', `/api/attempts/${mid}/run`, { qid: cQ.id, code: 'int main(){}' }), s10.req('POST', `/api/attempts/${mid}/run`, { qid: cQ.id, code: 'int main(){}' })]);
ok(rr.some(r => r.s === 429), 'runs are rate-limited (one every 2.5 s)');
await sleep(2600);
run = await s10.req('POST', `/api/attempts/${mid}/run`, { qid: cQ.id, code: 'int main( {' });
ok(run.j.compile.ok === false && /error/.test(run.j.compile.error), 'compile errors are shown to the student');
// answer every type correctly except msq (half right) and fill (wrong)
const opt = (q, txt) => q.options.find(o => o.t === txt).i;
const mcqQ = byT('mcq')[0], msqQ = byT('msq')[0], tfQ = byT('tf')[0], numQ = byT('num')[0], fillQ = byT('fill')[0], shortQ = byT('short')[0];
await s10.req('POST', `/api/attempts/${mid}/answer`, { qid: mcqQ.id, value: opt(mcqQ, 'Hash table') });
await s10.req('POST', `/api/attempts/${mid}/answer`, { qid: msqQ.id, value: [opt(msqQ, 'Merge sort')] });
await s10.req('POST', `/api/attempts/${mid}/answer`, { qid: tfQ.id, value: 1 });
await s10.req('POST', `/api/attempts/${mid}/answer`, { qid: numQ.id, value: '15' });
await s10.req('POST', `/api/attempts/${mid}/answer`, { qid: fillQ.id, value: 'unique' });
await s10.req('POST', `/api/attempts/${mid}/answer`, { qid: shortQ.id, value: 'An index is a structure such as a B-tree that helps the database quickly find rows without scanning the entire table. It makes lookups and search queries faster, but needs extra storage and makes writes slower.' });
await s10.req('POST', `/api/attempts/${mid}/answer`, { qid: pyQ.id, value: 'n=int(input())\nv=list(map(int,input().split()))\nprint(sum(v))\nprint(max(v))' });
await s10.req('POST', `/api/attempts/${mid}/answer`, { qid: cQ.id, value: '#include <stdio.h>\nint main(){int n;scanf("%d",&n);if(n>15){printf("0\\n");return 0;}long long f=1;for(int i=2;i<=n;i++)f*=i;printf("%lld\\n",f);}' });
ok((await s10.req('POST', `/api/attempts/${mid}/answer`, { qid: msqQ.id, value: [99] })).s === 400, 'invalid multiple-select options are refused');
const sub = await s10.req('POST', `/api/attempts/${mid}/submit`, {});
ok(sub.j.pending === true && /program/i.test(sub.j.pendingWhy || ''), 'after submitting, marks wait while programs are compiled and tested');
let det; for (let i = 0; i < 40; i++) { await sleep(500); det = (await admin.req('GET', '/api/attempts/' + mid)).j.attempt; if (!det.codePending) break; }
const qm = det.qmarks;
ok(!det.codePending, 'program evaluation finishes on the server');
ok(qm[mcqQ.id] === 2 && qm[tfQ.id] === 1 && qm[numQ.id] === 2, 'single choice, true/false and numeric answers marked exactly');
ok(qm[msqQ.id] === 1, 'multiple select: one of two correct options earns half marks');
ok(qm[fillQ.id] === 0, 'fill in the blank: a wrong word earns zero');
ok(det.match[shortQ.id] >= 80 && qm[shortQ.id] === 4, `written answer: ${det.match[shortQ.id]}% match with the model answer (≥ 80%) earns full marks`);
ok(det.codeRes[pyQ.id].passed === det.codeRes[pyQ.id].total && qm[pyQ.id] === 6, `Python program passes all ${det.codeRes[pyQ.id].total} tests including hidden → full marks`);
const cr = det.codeRes[cQ.id];
ok(cr.passed === 3 && cr.total === 4 && qm[cQ.id] === 5.5, `C program that gets n > 15 wrong (hidden test 20!) → ${cr.passed}/${cr.total} tests (75%, just below the 80% bar) → proportional 5.5 of 6 marks${cr.passed === 3 ? '' : ' ' + JSON.stringify(cr).slice(0, 700)}`);
const sres = (await s10.req('GET', '/api/data')).j.attempts.find(x => x.id === mid);
ok(sres.pending !== true && sres.score === det.score, `student now sees the final score (${sres.score}/${sres.max})`);

console.log('Paper builder rules');
const mk = qs => admin.req('POST', '/api/exams', { title: 'T', subject: 'X', code: 'X1', year: 3, sem: 5, start: Date.now() + 864e5, duration: 30, window: 30, examinerId: 'u_rao', questions: qs });
ok((await mk([{ type: 'code', text: 'x', lang: 'cobol', tests: [{ input: '', output: '1' }], marks: 2 }])).s === 400, 'a language the server cannot run is refused');
ok((await mk([{ type: 'code', text: 'x', lang: 'python', tests: [{ input: '', output: '1', hidden: true }], marks: 2 }])).s === 400, 'a programming question needs at least one visible test');
ok((await mk([{ type: 'msq', text: 'x', options: ['a', 'b'], answers: [], marks: 2 }])).s === 400, 'multiple select needs a correct option');
ok((await mk([{ type: 'num', text: 'x', answer: 'abc', marks: 2 }])).s === 400, 'numeric questions need a numeric answer');
const good = await mk([{ type: 'short', text: 'Explain X', model: 'X is Y', marks: 4 }, { type: 'code', text: 'echo', lang: 'javascript', tests: [{ input: 'hi', output: 'hi' }], marks: 2 }]);
ok(good.s === 200 && good.j.exam.matchPct === 80 && good.j.exam.codePct === 80, 'a mixed paper saves, with 80% defaults for matching');
const fill = await admin.req('POST', '/api/code/try', { lang: 'python', code: 'print(int(input())**2)', tests: [{ input: '7', output: null }, { input: '12', output: null }] });
ok(fill.j.results.map(r => r.stdout.trim()).join(',') === '49,144', 'admin “fill outputs from model solution” computes expected outputs');
ok((await khan.req('POST', '/api/code/try', { lang: 'python', code: 'print(1)', tests: [] })).s === 403, 'examiners without the scheduling permission cannot use the compiler');

console.log('Input hardening');
const big = await admin.req('POST', '/api/presence', { view: 'x'.repeat(40000) }); ok(big.s === 413, 'oversized body refused');
const nj = await fetch(BASE + '/api/login', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: 'x' }); ok(nj.status === 415, 'non-JSON body refused');
const trav = await fetch(BASE + '/../server.js'); ok(trav.status === 404, 'path traversal to server source refused');
const csv = await admin.req('GET', '/api/export.csv'); ok(typeof csv.j === 'string' && csv.h.get('content-disposition').includes('attachment'), 'CSV export downloads');
ok(admin.jar && (await admin.req('POST', '/api/logout', {})).s === 200 && (await admin.req('GET', '/api/me')).s === 401, 'logout ends the session on the server');

console.log(`\n${pass} passed, ${failN} failed`);
process.exit(failN ? 1 : 0);
