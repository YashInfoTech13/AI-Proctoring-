'use strict';
/* Multi-college platform: colleges (created by the platform owner), subjects with course outcomes,
   the question bank (upload Excel / Word / PDF, branded templates) and per-student random papers. */
const qb = require('./qbank');
const { imageInfo } = require('./ooxml');

module.exports = function collegeRoutes(D) {
  const { route, fail, str, int, num, now, rid, audit, alertAdmins, hashPw, pwPolicy, CFG, RUNNER, MIN, U, S, E, A, B, C, saveU, saveC, saveB, Q, userIn, collegeByCode, killSession, cleanQuestion, shuffle, STAFF, pub, brandOf, FINAL } = D;
  const saveS = s => Q.uS.run(s.id, JSON.stringify(s));
  const isSup = ctx => !!(ctx.superUser || ctx.user.role === 'super');

  /* ------------------------------------------------ helpers */
  const LOGO = /^data:image\/(png|jpeg);base64,[A-Za-z0-9+/=]+$/;
  const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}\.[a-z]{2,24}$/i;
  const PHONE = /^\+?[\d][\d\s()-]{5,19}$/;
  const URLRE = /^https?:\/\/[^\s<>"]{3,200}$/i;
  const check = (v, re, label, req) => { v = str(v, 300).trim(); if (!v) { if (req) throw fail(400, `${label} is required.`); return ''; } if (!re.test(v)) throw fail(400, `${label} does not look right.`); return v; };
  const list = (v, n = 40, len = 60) => (Array.isArray(v) ? v : String(v || '').split(/[,\n]/)).map(x => str(x, len).trim()).filter(Boolean).slice(0, n);
  const NORM = t => String(t || '').toLowerCase().replace(/[^a-z0-9]/g, '');
  const collegeOf = ctx => { const c = C.get(ctx.user.cid); if (!c) throw fail(400, 'Open a college first.'); return c; };
  const subjectOf = (c, code) => (c.subjects || []).find(s => s.code === code);
  const statsFor = items => { const by = k => { const o = {}; for (const q of items) { const vs = Array.isArray(q[k]) ? q[k] : [q[k] || '—']; for (const v of vs.length ? vs : ['—']) o[v] = (o[v] || 0) + 1; } return o; }; return { total: items.length, type: by('type'), bloom: by('bloom'), co: by('co'), po: by('po'), difficulty: by('difficulty'), topic: by('topic'), marks: items.reduce((s, q) => s + (q.marks || 0), 0) }; };
  const bankPublic = q => { const { cid, ...o } = q; return o; };

  function collegeFull(c, forSuper) {
    const o = { ...c }; if (!forSuper) delete o.notes;
    const users = [...U.values()].filter(u => u.cid === c.id);
    o.stats = { students: users.filter(u => u.role === 'student').length, examiners: users.filter(u => u.role === 'examiner').length, admins: users.filter(u => u.role === 'admin').length, exams: [...E.values()].filter(e => e.cid === c.id).length, bank: [...B.values()].filter(q => q.cid === c.id).length };
    const ex = new Set([...E.values()].filter(e => e.cid === c.id).map(e => e.id));
    let att = 0, live = 0, sum = 0, fin = 0; for (const a of A.values()) if (ex.has(a.examId)) { att++; if (a.status === 'in-progress' && now() - (a.lastHb || 0) < 60e3) live++; if (FINAL.has(a.status)) { fin++; sum += a.pct || 0; } }
    Object.assign(o.stats, { attempts: att, live, avg: fin ? Math.round(sum / fin) : 0, online: [...S.values()].filter(s => now() - s.last < 120e3 && ((U.get(s.uid) || {}).cid === c.id)).length });
    o.admins = users.filter(u => u.role === 'admin').map(u => ({ id: u.id, username: u.username, name: u.name, email: u.email || '', active: !!u.active, enrolled: !!u.totp, lastLogin: u.lastLogin || 0 }));
    return o;
  }
  function platformStats() {
    const cols = [...C.values()].map(c => collegeFull(c, true)).sort((a, b) => a.name.localeCompare(b.name));
    const tot = k => cols.reduce((s, c) => s + c.stats[k], 0);
    return { colleges: cols, totals: { colleges: cols.length, active: cols.filter(c => c.status !== 'suspended').length, students: tot('students'), examiners: tot('examiners'), exams: tot('exams'), attempts: tot('attempts'), live: tot('live'), bank: tot('bank'), online: tot('online') } };
  }

  /* ------------------------------------------------ colleges (platform owner) */
  const FIELDS = { name: 120, short: 30, type: 40, affiliation: 120, university: 120, established: 4, accreditation: 80, address: 300, city: 60, state: 60, country: 60, pincode: 10, contactPerson: 80, contactDesignation: 80, tagline: 140, aisheCode: 20, principal: 80 };
  function applyInfo(c, b, sup) {
    for (const [k, n] of Object.entries(FIELDS)) if (b[k] !== undefined) c[k] = str(b[k], n).trim();
    if (b.website !== undefined) c.website = check(b.website, URLRE, 'Website (start with https://)');
    if (b.email !== undefined) c.email = check(b.email, EMAIL, 'College email', sup);
    if (b.phone !== undefined) c.phone = check(b.phone, PHONE, 'College phone');
    if (b.contactPhone !== undefined) c.contactPhone = check(b.contactPhone, PHONE, 'Contact person phone', sup);
    if (b.contactEmail !== undefined) c.contactEmail = check(b.contactEmail, EMAIL, 'Contact person email', sup);
    if (b.color !== undefined) c.color = /^#[0-9a-f]{6}$/i.test(b.color) ? b.color : '';
    if (b.departments !== undefined) c.departments = list(b.departments, 40, 60);
    if (b.logo !== undefined) { if (b.logo && (typeof b.logo !== 'string' || b.logo.length > 400e3 || !LOGO.test(b.logo))) throw fail(400, 'Logo must be a PNG or JPEG under 300 KB.'); if (b.logo) { const im = imageInfo(Buffer.from(b.logo.split(',')[1], 'base64')); if (!im || im.w > 2000 || im.h > 2000) throw fail(400, 'Logo must be a real PNG or JPEG image (up to 2000×2000).'); } c.logo = b.logo || ''; }
    if (c.established && !/^(18|19|20)\d\d$/.test(c.established)) throw fail(400, 'Established year should be like 1998.');
    if (!c.name) throw fail(400, 'College name is required.');
  }
  route('GET', '/api/colleges', { sup: true, imp: true }, () => platformStats());
  route('POST', '/api/colleges', { sup: true, max: 900e3 }, async ctx => {
    const b = ctx.body; const prev = b.id ? C.get(str(b.id, 40)) : null; if (b.id && !prev) throw fail(404, 'No such college.');
    const code = str(b.code, 12).trim().toUpperCase();
    if (!/^[A-Z0-9][A-Z0-9-]{1,11}$/.test(code)) throw fail(400, 'College code: 2–12 letters or digits (e.g. SIT or GCE-PUNE). Students type it at sign-in.');
    const clash = collegeByCode(code); if (clash && (!prev || clash.id !== prev.id)) throw fail(409, 'That college code is already used.');
    const status = b.status === 'suspended' ? 'suspended' : 'active';
    if (prev && prev.status !== status && !(ctx.sess.stepup > now())) throw fail(403, 'Confirm with your authenticator code.', { stepup: true });
    const c = prev ? { ...prev } : { id: rid('c_', 8), created: now(), subjects: [], perms: {} };
    applyInfo(c, b, true); c.code = code; c.status = status; c.maxStudents = int(b.maxStudents, 0, 1e6, 0); c.notes = str(b.notes, 1000); c.updated = now();
    let admin = null;
    if (!prev || b.adminUsername) {
      const un = str(b.adminUsername, 32).trim().toLowerCase(); if (!/^[a-z0-9._-]{3,32}$/.test(un)) throw fail(400, 'College admin username: 3–32 lowercase letters, digits, dot, dash or underscore.');
      if (userIn(c.id, un)) throw fail(409, 'That admin username already exists in this college.');
      const pw = str(b.adminPassword, 200); const bad = pwPolicy(pw, un); if (bad) throw fail(400, 'Admin password: ' + bad);
      admin = { id: rid('u_', 9), cid: c.id, username: un, name: str(b.adminName, 80).trim() || 'College Admin', role: 'admin', dept: 'Examination cell', email: check(b.adminEmail, EMAIL, 'Admin email'), phone: check(b.adminPhone, PHONE, 'Admin phone'), active: true, created: now(), pass: await hashPw(pw), mustChange: true };
    }
    saveC(c); if (admin) saveU(admin);
    if (prev && prev.status !== status) { for (const s of [...S.values()]) { const u = U.get(s.uid); if (u && u.cid === c.id && status === 'suspended') killSession(s); } alertAdmins('college', 'high', `College ${c.name} (${c.code}) ${status === 'suspended' ? 'suspended' : 'reactivated'}`, { ...ctx, user: { ...ctx.user, cid: c.id } }); }
    audit(ctx, `${prev ? 'Updated' : 'Created'} college ${c.name} (${c.code})${admin ? `, admin account ${admin.username}` : ''}${prev && prev.status !== status ? ', status ' + status : ''}`);
    return { college: collegeFull(c, true), admin: admin ? pub(admin) : null };
  });
  route('POST', '/api/colleges/:id/enter', { sup: true, imp: true }, ctx => {
    const c = C.get(ctx.params.id); if (!c) throw fail(404, 'No such college.');
    ctx.sess.cid = c.id; ctx.sess.imp = null; saveS(ctx.sess); audit({ ...ctx, user: { ...(ctx.superUser || ctx.user), cid: c.id } }, `Platform administrator opened college ${c.name} to manage it`);
    return { ok: true, college: brandOf(c) };
  });
  route('POST', '/api/colleges/leave', { sup: true, imp: true }, ctx => { ctx.sess.cid = null; ctx.sess.imp = null; saveS(ctx.sess); return { ok: true }; });

  /* the college's own admin can keep contact details and branding up to date */
  route('GET', '/api/college', { imp: true }, ctx => { const c = collegeOf(ctx); return { college: ctx.user.role === 'admin' ? collegeFull(c, isSup(ctx)) : brandOf(c) }; });
  route('POST', '/api/college', { roles: ['admin'], max: 900e3 }, ctx => {
    const c = { ...collegeOf(ctx) }; const b = { ...ctx.body }; if (!isSup(ctx)) { delete b.name; } delete b.code; delete b.status;
    applyInfo(c, b, false); c.updated = now(); saveC(c); audit(ctx, 'Updated college profile'); return { college: collegeFull(c, isSup(ctx)) };
  });

  /* ------------------------------------------------ subjects + course outcomes */
  function cleanCos(v) { return (Array.isArray(v) ? v : []).slice(0, 12).map(x => { const co = str(x.co, 6).toUpperCase(); if (!/^CO\d{1,2}$/.test(co)) return null; const map = {}; for (const [k, n] of Object.entries(x.map || {})) if (/^(PO|PSO)\d{1,2}$/.test(k) && [1, 2, 3].includes(+n)) map[k] = +n; return { co, statement: str(x.statement, 400).trim(), map, target: int(x.target, 0, 100, 60) }; }).filter(Boolean); }
  function upsertSubject(c, b) {
    const code = str(b.code, 20).trim().toUpperCase(); if (!/^[A-Z0-9][A-Z0-9 _.-]{1,19}$/.test(code)) throw fail(400, 'Subject code like CS301 is required.');
    c.subjects = c.subjects || []; let s = subjectOf(c, code); if (!s) { s = { code, cos: [] }; c.subjects.push(s); }
    if (b.name !== undefined) s.name = str(b.name, 100).trim() || s.name || code;
    if (!s.name) s.name = code;
    if (b.year !== undefined && b.year !== '') s.year = int(b.year, 1, 6, 1); if (b.sem !== undefined && b.sem !== '') s.sem = int(b.sem, 1, 12, 1);
    if (b.dept !== undefined) s.dept = str(b.dept, 60).trim(); if (b.faculty !== undefined) s.faculty = str(b.faculty, 80).trim();
    if (b.cos !== undefined) s.cos = cleanCos(b.cos);
    c.subjects.sort((x, y) => (x.year || 0) - (y.year || 0) || (x.sem || 0) - (y.sem || 0) || x.code.localeCompare(y.code));
    return s;
  }
  route('POST', '/api/subjects', { roles: STAFF, perm: 'bank' }, ctx => { const c = { ...collegeOf(ctx) }; c.subjects = (c.subjects || []).map(x => ({ ...x })); const s = upsertSubject(c, ctx.body); saveC(c); audit(ctx, `Saved subject ${s.code} ${s.name}`); return { subject: s, subjects: c.subjects }; });
  route('POST', '/api/subjects/:code/delete', { roles: ['admin'] }, ctx => {
    const c = { ...collegeOf(ctx) }; const code = str(ctx.params.code, 20).toUpperCase(); const n = [...B.values()].filter(q => q.cid === c.id && q.subject === code).length;
    if (n) throw fail(409, `Subject ${code} still has ${n} question(s) in the bank. Delete them first.`);
    c.subjects = (c.subjects || []).filter(s => s.code !== code); saveC(c); audit(ctx, `Deleted subject ${code}`); return { subjects: c.subjects };
  });

  /* ------------------------------------------------ question bank */
  route('GET', '/api/qbank', { roles: STAFF, perm: 'bank', imp: true }, ctx => {
    const c = collegeOf(ctx); const sub = str(ctx.q.get('subject'), 20).toUpperCase();
    const mine = [...B.values()].filter(q => q.cid === c.id); const items = sub ? mine.filter(q => q.subject === sub) : mine;
    const per = {}; for (const q of mine) per[q.subject] = (per[q.subject] || 0) + 1;
    return { subjects: (c.subjects || []).map(s => ({ ...s, count: per[s.code] || 0 })), items: items.slice(0, 5000).map(bankPublic), stats: statsFor(items), college: brandOf(c), langs: RUNNER.info().languages };
  });
  const PENDING = new Map(); setInterval(() => { for (const [k, v] of PENDING) if (v.exp < now()) PENDING.delete(k); }, 60e3).unref();
  const ansText = q => q.type === 'mcq' || q.type === 'tf' ? (q.options || [])[q.answer] ?? '' : q.type === 'msq' ? (q.answers || []).map(i => String.fromCharCode(65 + i)).join(', ') : q.type === 'num' ? `${q.answer}${q.unit ? ' ' + q.unit : ''}${q.tol ? ' ± ' + q.tol : ''}` : q.type === 'fill' ? (q.accepted || []).join(' | ') : q.type === 'code' ? `${(q.tests || []).length} test(s), ${(q.tests || []).filter(t => t.hidden).length} hidden · ${q.lang}` : (q.model || '').slice(0, 160) + ((q.model || '').length > 160 ? '…' : '');
  route('POST', '/api/qbank/upload', { roles: STAFF, perm: 'bank', max: 16e6 }, ctx => {
    const c = collegeOf(ctx); const name = str(ctx.body.filename, 200); const data = str(ctx.body.data, 15e6).replace(/^data:[^,]*,/, '');
    if (!/\.(xlsx|xlsm|docx|pdf|csv|txt)$/i.test(name)) throw fail(400, 'Upload an Excel (.xlsx), Word (.docx), PDF or CSV file.');
    const buf = Buffer.from(data, 'base64'); if (!buf.length) throw fail(400, 'The file is empty.'); if (buf.length > 10e6) throw fail(413, 'File is larger than 10 MB.');
    let r; try { r = qb.parseFile(name, buf); } catch (e) { throw fail(400, e.message || 'Could not read this file.'); }
    /* the subject code written in the file wins; otherwise the subject open on screen */
    const sub = String(r.meta.code || '').toUpperCase().replace(/[^A-Z0-9 _.-]/g, '').slice(0, 20) || str(ctx.body.subject, 20).toUpperCase();
    const have = new Set([...B.values()].filter(q => q.cid === c.id && q.subject === sub).map(q => q.type + '|' + NORM(q.text)));
    const langs = RUNNER.info().languages || {};
    const items = r.questions.map((q, i) => { const w = []; if (q.type === 'code' && !langs[q.lang]) w.push(`Language ${q.lang} is not installed on this server.`); if (q.type === 'code' && !q.tests.some(t => !t.hidden)) w.push('Needs at least one visible test.'); return { i, ...q, answerText: ansText(q), dup: have.has(q.type + '|' + NORM(q.text)), blockers: w }; });
    const token = rid('up_', 16); PENDING.set(token, { uid: ctx.user.id, cid: c.id, exp: now() + 30 * MIN, items, meta: r.meta, cos: r.cos || [], name, kind: r.kind });
    audit(ctx, `Uploaded question file ${name} (${r.kind}): ${items.length} questions read, ${r.errors.length} rows with errors`);
    return { token, kind: r.kind, filename: name, subject: sub, subjectKnown: !!subjectOf(c, sub), meta: r.meta, cos: r.cos || [], items, errors: r.errors, warnings: r.warnings, stats: statsFor(items) };
  });
  route('POST', '/api/qbank/import', { roles: STAFF, perm: 'bank', max: 200e3 }, ctx => {
    const pend = PENDING.get(str(ctx.body.token, 40)); if (!pend || pend.uid !== ctx.user.id || pend.exp < now()) throw fail(410, 'The preview expired. Upload the file again.');
    const c = { ...collegeOf(ctx) }; if (pend.cid !== c.id) throw fail(403, 'Wrong college.'); c.subjects = (c.subjects || []).map(x => ({ ...x }));
    const code = str(ctx.body.subject || pend.meta.code, 20).toUpperCase(); const known = !!subjectOf(c, code);
    const sub = upsertSubject(c, known ? { code } : { code, name: ctx.body.subjectName || pend.meta.name, year: ctx.body.year || pend.meta.year, sem: ctx.body.sem || pend.meta.sem, dept: ctx.body.dept ?? pend.meta.dept, faculty: pend.meta.faculty });
    if (pend.cos.length && (!sub.cos || !sub.cos.length || ctx.body.replaceCos)) sub.cos = cleanCos(pend.cos);
    const skip = new Set((Array.isArray(ctx.body.exclude) ? ctx.body.exclude : []).map(Number));
    const have = new Set([...B.values()].filter(q => q.cid === c.id && q.subject === sub.code).map(q => q.type + '|' + NORM(q.text)));
    let n = 0, dups = 0; const failed = [];
    for (const it of pend.items) {
      if (skip.has(it.i)) continue; const key = it.type + '|' + NORM(it.text);
      if (have.has(key) && ctx.body.skipDupes !== false) { dups++; continue; }
      let q; try { const { i, dup, blockers, answerText, _src, ...raw } = it; q = cleanQuestion({ ...raw, id: undefined }, it.i); } catch (e) { failed.push({ where: it._src, msg: e.msg || e.message }); continue; }
      q.id = rid('qb', 8); Object.assign(q, { cid: c.id, subject: sub.code, by: ctx.user.id, byName: ctx.user.name, created: now(), src: pend.name });
      saveB(q); have.add(key); n++;
    }
    saveC(c); PENDING.delete(str(ctx.body.token, 40));
    audit(ctx, `Imported ${n} question(s) into ${sub.code} from ${pend.name}${dups ? `, skipped ${dups} duplicate(s)` : ''}${failed.length ? `, ${failed.length} rejected` : ''}`);
    return { imported: n, duplicates: dups, failed, subject: sub };
  });
  route('POST', '/api/qbank/item', { roles: STAFF, perm: 'bank', max: 200e3 }, ctx => {
    const c = collegeOf(ctx); const b = ctx.body; const prev = b.id ? B.get(str(b.id, 40)) : null; if (b.id && (!prev || prev.cid !== c.id)) throw fail(404, 'No such question.');
    const sub = str(b.subject, 20).toUpperCase(); if (!subjectOf(c, sub)) throw fail(400, 'Choose a subject (add it first if it is new).');
    if (prev && ctx.user.role !== 'admin' && prev.by !== ctx.user.id) throw fail(403, 'You can only edit questions you added. Ask the admin.');
    const q = cleanQuestion({ ...b, id: undefined }, 0); q.id = prev ? prev.id : rid('qb', 8);
    Object.assign(q, { cid: c.id, subject: sub, by: prev ? prev.by : ctx.user.id, byName: prev ? prev.byName : ctx.user.name, created: prev ? prev.created : now(), updated: now(), src: prev ? prev.src : 'manual' });
    saveB(q); audit(ctx, `${prev ? 'Edited' : 'Added'} bank question in ${sub}: ${q.text.slice(0, 60)}`); return { item: bankPublic(q) };
  });
  route('POST', '/api/qbank/delete', { roles: STAFF, perm: 'bank' }, ctx => {
    const c = collegeOf(ctx); let n = 0;
    for (const id of (Array.isArray(ctx.body.ids) ? ctx.body.ids : []).slice(0, 5000)) { const q = B.get(str(id, 40)); if (!q || q.cid !== c.id) continue; if (ctx.user.role !== 'admin' && q.by !== ctx.user.id) continue; B.delete(q.id); Q.dB.run(q.id); n++; }
    audit(ctx, `Deleted ${n} bank question(s)`); return { deleted: n };
  });
  const MIME = { xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', csv: 'text/csv; charset=utf-8' };
  const fileOut = (ctx, buf, name, fmt) => { ctx.res.writeHead(200, { 'Content-Type': MIME[fmt], 'Content-Disposition': `attachment; filename="${name.replace(/[^\w.-]+/g, '_')}"`, 'Cache-Control': 'no-store', 'Content-Length': buf.length }); ctx.res.end(buf); };
  route('GET', '/api/qbank/template.:fmt', { roles: STAFF, perm: 'bank' }, ctx => {
    const fmt = ctx.params.fmt; if (!MIME[fmt]) throw fail(404, 'Not found.');
    const c = collegeOf(ctx); const s = subjectOf(c, str(ctx.q.get('subject'), 20).toUpperCase()) || {};
    const meta = { code: s.code || '', name: s.name || '', year: s.year || '', sem: s.sem || '', dept: s.dept || '', faculty: ctx.user.role === 'examiner' ? ctx.user.name : (s.faculty || '') };
    const buf = fmt === 'xlsx' ? qb.templateXlsx(c, meta) : fmt === 'docx' ? qb.templateDocx(c, meta) : Buffer.from(qb.templateCsv(), 'utf8');
    audit(ctx, `Downloaded the ${fmt.toUpperCase()} question-bank template${s.code ? ' for ' + s.code : ''}`);
    fileOut(ctx, buf, `${c.code}_${s.code || 'QuestionBank'}_template.${fmt}`, fmt);
  });
  route('GET', '/api/qbank/export.xlsx', { roles: STAFF, perm: 'download', what: 'the question bank' }, ctx => {
    const c = collegeOf(ctx); const code = str(ctx.q.get('subject'), 20).toUpperCase(); const s = subjectOf(c, code) || {};
    const items = [...B.values()].filter(q => q.cid === c.id && (!code || q.subject === code));
    const buf = qb.templateXlsx(c, { code: s.code || '', name: s.name || '', year: s.year || '', sem: s.sem || '', dept: s.dept || '' }, items, s.cos);
    audit(ctx, `Exported ${items.length} bank question(s)${code ? ' of ' + code : ''} as Excel`);
    fileOut(ctx, buf, `${c.code}_${code || 'all'}_question_bank.xlsx`, 'xlsx');
  });

  /* ------------------------------------------------ blueprint: rules that draw a different paper for every student */
  const arr = (v, re, n = 12) => (Array.isArray(v) ? v : []).map(x => str(x, 80).trim()).filter(x => !re || re.test(x)).slice(0, n);
  function cleanDraw(v, cid) {
    return (Array.isArray(v) ? v : []).slice(0, 30).map(r => ({
      subject: str(r.subject, 20).toUpperCase(), count: int(r.count, 1, 200, 1), section: str(r.section, 60).trim(), marks: num(r.marks, 0, 100, 0),
      types: arr(r.types, /^(mcq|msq|tf|num|fill|short|code)$/), blooms: arr(r.blooms, /^L[1-6]$/), cos: arr(r.cos, /^CO\d{1,2}$/), diffs: arr(r.diffs, /^(Easy|Medium|Hard)$/), topics: arr(r.topics, null, 20),
    })).filter(r => r.subject);
  }
  const matches = (q, r) => q.subject === r.subject && (!r.types.length || r.types.includes(q.type)) && (!r.blooms.length || r.blooms.includes(q.bloom)) && (!r.cos.length || r.cos.includes(q.co)) && (!r.diffs.length || r.diffs.includes(q.difficulty || 'Medium')) && (!r.topics.length || r.topics.includes(q.topic || ''));
  function drawCheck(draw, cid) {
    const bank = [...B.values()].filter(q => q.cid === cid); const used = new Set();
    return draw.map((r, k) => { const pool = bank.filter(q => matches(q, r)); const free = pool.filter(q => !used.has(q.id)); free.slice(0, r.count).forEach(q => used.add(q.id)); const marks = r.marks || (pool.length ? Math.round(pool.reduce((s, q) => s + q.marks, 0) / pool.length * 2) / 2 : 0); return { n: k + 1, count: r.count, matching: pool.length, available: free.length, short: free.length < r.count, marks: r.marks ? r.marks * r.count : marks * r.count, variety: pool.length > r.count ? Math.round((1 - r.count / pool.length) * 100) : 0 }; });
  }
  function drawFor(ex) {
    const bank = [...B.values()].filter(q => q.cid === ex.cid); const used = new Set(); const out = [];
    for (const r of ex.draw || []) {
      for (const q of shuffle(bank.filter(x => matches(x, r) && !used.has(x.id))).slice(0, r.count)) {
        used.add(q.id); const { cid, by, byName, created, updated, src, subject, ...copy } = JSON.parse(JSON.stringify(q));
        copy.section = r.section || copy.section || ''; if (r.marks) copy.marks = r.marks; copy.fromBank = subject; out.push(copy);
      }
    }
    return out;
  }
  const qCountOf = e => (e.pick || (e.questions || []).length) + (e.draw || []).reduce((s, r) => s + r.count, 0);
  route('POST', '/api/exams/draw-check', { roles: STAFF, perm: 'schedule' }, ctx => {
    const draw = cleanDraw(ctx.body.draw, ctx.user.cid); const rules = drawCheck(draw, ctx.user.cid);
    const samples = [0, 1].map(() => drawFor({ cid: ctx.user.cid, draw }).map(q => ({ id: q.id, type: q.type, text: q.text.slice(0, 140), bloom: q.bloom, co: q.co, marks: q.marks, section: q.section })));
    const overlap = samples[0].length ? Math.round(samples[0].filter(q => samples[1].some(x => x.id === q.id)).length / samples[0].length * 100) : 0;
    return { rules, samples, overlap };
  });

  return { cleanDraw, drawCheck, drawFor, bankPublic, platformStats, qCountOf, upsertSubject };
};
