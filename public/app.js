'use strict';
/* ProctorX client. Talks only to its own server; works under a strict Content-Security-Policy (no inline script). */
(() => {
/* ---------------- utilities ---------------- */
const $ = (s, r = document) => r.querySelector(s);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const MIN = 60000, DAY = 86400000;
const now = () => Date.now();
const fmtD = ms => new Date(ms).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
const fmtDay = ms => new Date(ms).toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short' });
const fmtT = ms => new Date(ms).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
const clock = s => { s = Math.max(0, Math.round(s)); const h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60), x = s % 60; return (h ? h + ':' : '') + String(m).padStart(2, '0') + ':' + String(x).padStart(2, '0'); };
const avg = a => a.length ? a.reduce((x, y) => x + y, 0) / a.length : 0;
const r1 = x => Math.round(x * 10) / 10;
const localInput = ms => new Date(ms - new Date(ms).getTimezoneOffset() * MIN).toISOString().slice(0, 16);
const rel = ms => { const d = ms - now(), a = Math.abs(d), f = a < MIN ? 'moments' : a < 3600000 ? Math.round(a / MIN) + ' min' : a < DAY ? Math.round(a / 3600000) + ' h' : Math.round(a / DAY) + ' days'; return d > 0 ? 'in ' + f : f + ' ago'; };
const groupBy = (arr, fn) => arr.reduce((m, x) => { const k = fn(x); (m[k] = m[k] || []).push(x); return m; }, {});
const sleep = ms => new Promise(r => setTimeout(r, ms));
new MutationObserver(() => { for (const c of document.querySelectorAll('.stack td:not([data-l])')) { let i = 0, p = c; while ((p = p.previousElementSibling)) i += p.colSpan; const t = c.closest('table'); c.dataset.l = (t && t.rows[0] && t.rows[0].cells[i]) ? t.rows[0].cells[i].textContent : ''; } }).observe(document, { childList: true, subtree: true });

const VT = { tab: ['Tab / window switch', 8], fs: ['Left full screen', 5], noface: ['Face not visible', 6], multi: ['More than one person', 12], look: ['Looking away', 3], cam: ['Camera covered or dark', 10], frozen: ['Camera feed frozen', 10], voice: ['Voice or noise', 4], keys: ['Blocked shortcut', 3], clip: ['Copy / paste attempt', 4], devtools: ['Developer tools', 6], idle: ['Idle too long', 2], display: ['Second display', 10], resize: ['Window shrunk', 4], nocam: ['Camera stopped', 15], offline: ['Connection lost', 6], device: ['Second device / session', 15], ip: ['Network address changed', 8], speed: ['Answer-speed anomaly', 5], info: ['Note', 0] };
const vl = t => (VT[t] || [t])[0], vw = t => (VT[t] || [0, 0])[1];
const FINAL = new Set(['submitted', 'auto-submitted', 'terminated']);
const risk = i => i >= 80 ? ['Low risk', 'ok'] : i >= 60 ? ['Medium risk', 'warn'] : ['High risk', 'bad'];
const exStatus = e => { const t = now() + (S.skew || 0); return t < e.start ? 'upcoming' : t <= e.start + e.window * MIN ? 'live' : 'closed'; };
const stChip = s => s === 'live' ? '<span class="chip live"><span class="dot"></span>Live</span>' : s === 'upcoming' ? '<span class="chip warn">Upcoming</span>' : '<span class="chip">Closed</span>';

/* ---------------- state + API ---------------- */
let CSRF = '';
const S = { perms: {}, alerts: [], unseen: 0, monTab: 'wall', scans: null, spot: null, cfg: { org: 'ProctorX', demo: false }, me: null, real: null, mustChange: false, view: '', step: 'cred', ticket: '', enroll: null, err: '', draft: null, bank: null, af: {}, exf: 'all', uf: '', rf: 'pending', feed: [], live: new Map(), mode: null, skew: 0 };
let D = { users: [], exams: [], attempts: [] };
async function api(method, url, body, opt = {}) {
  const h = {}; if (method !== 'GET') { h['Content-Type'] = 'application/json'; h['X-CSRF'] = CSRF; }
  let r; try { r = await fetch(url, { method, headers: h, body: body ? JSON.stringify(body) : undefined, credentials: 'same-origin', cache: 'no-store' }); }
  catch (e) { const x = new Error('Cannot reach the server. Check your connection.'); x.status = 0; throw x; }
  let j = {}; try { j = await r.json(); } catch { }
  if (r.ok) return j;
  if (r.status === 401 && !opt.quiet && !url.startsWith('/api/login')) { const was = !!S.me; S.me = null; stopAll(); if (was) { render(); toast(j.error || 'Please sign in again.', 'warn'); } }
  if (r.status === 403 && j.stepup && !opt.noStep) { await stepUp(); return api(method, url, body, { ...opt, noStep: true }); }
  if (r.status === 423 && j.mustChange) { S.mustChange = true; render(); }
  const e = new Error(j.error || 'Request failed (' + r.status + ')'); e.status = r.status; e.data = j; throw e;
}
async function loadData() { D = await api('GET', '/api/data'); S.skew = (D.now || now()) - now(); if (D.perms) S.perms = D.perms; }
const byU = id => D.users ? D.users.find(u => u.id === id) : null;
const byE = id => D.exams.find(e => e.id === id);
const isStaff = () => S.me && S.me.role !== 'student';
const can = p => !!(S.perms || {})[p];
const isAdmin = () => S.me && S.me.role === 'admin' && !S.real;
function secAttempt(kind, where) { if (!S.me || ((S.me.role === 'admin' || S.me.role === 'super') && !S.real)) return; api('POST', '/api/security/attempt', { kind, where: where || (S.mode === 'room' ? 'the exam screen' : S.mode === 'check' ? 'the exam check-in' : S.mode === 'lobby' ? 'the exam lobby' : (navFor().find(n => n[0] === S.view) || [0, S.view])[1]) }).catch(() => { }); toast(kind === 'print' ? 'Printing is disabled. Your admin has been notified.' : kind === 'screenshot' ? 'Screenshots are not allowed. Your admin has been notified.' : 'Saving and downloading are restricted to the admin. Your admin has been notified.', 'bad'); }
async function download(url, name) {
  try { const r = await fetch(url, { credentials: 'same-origin', cache: 'no-store' }); if (!r.ok) { let j = {}; try { j = await r.json(); } catch { } modal(`<h2>Download blocked</h2><p>${esc(j.error || 'Not allowed.')}</p><div class="row"><span class="sp"></span><button class="btn pri" data-act="close">OK</button></div>`, 'alarm'); return; }
    const b = await r.blob(); const a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 4000); toast('Download started'); } catch (e) { toast('Download failed', 'bad'); }
}

/* ---------------- toasts + modals ---------------- */
function toast(m, k = '') { const t = document.createElement('div'); t.className = 'toast ' + k; t.textContent = m; $('#toasts').appendChild(t); setTimeout(() => t.remove(), 4500); }
function modal(html, cls = '', bind) { $('#modal').innerHTML = `<div class="ov" data-ov="1"><div class="md ${cls}" role="dialog" aria-modal="true">${html}</div></div>`; const m = $('#modal .md'); bind && bind(m); const f = m.querySelector('input,textarea,button.pri'); f && f.focus(); }
let modalLock = false;
function closeModal() { $('#modal').innerHTML = ''; if (S.spot) { const id = S.spot; S.spot = null; api('POST', '/api/proctor', { id, cmd: 'watch', on: false }).catch(() => { }); } }
function confirmBox(title, text, ok, fn, danger) { modal(`<h2>${esc(title)}</h2><p>${esc(text)}</p><div class="row"><span class="sp"></span><button class="btn ghost" data-act="close">Cancel</button><button class="btn ${danger ? 'alarm' : 'pri'}" id="cfOk">${esc(ok)}</button></div>`, '', m => { $('#cfOk', m).onclick = () => { closeModal(); fn(); }; }); }
function stepUp() {
  return new Promise((resolve, reject) => {
    modal(`<h2>Confirm it’s you</h2><p>This action is sensitive. Enter the current code from your authenticator app.</p><form id="suF" class="grid" style="gap:12px"><input name="code" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="••••••" style="font-size:24px;letter-spacing:8px;text-align:center" required><p class="err" id="suE" hidden></p>${S.cfg.demo ? '<p class="sm mut">Demo code: <b id="suDemo">…</b></p>' : ''}<div class="row"><span class="sp"></span><button type="button" class="btn ghost" id="suC">Cancel</button><button class="btn pri">Confirm</button></div></form>`, '', m => {
      if (S.cfg.demo) api('GET', '/api/demo/totp').then(r => { const d = $('#suDemo'); if (d) d.textContent = r.code; }).catch(() => { });
      $('#suC', m).onclick = () => { closeModal(); reject(new Error('Cancelled')); };
      $('#suF', m).onsubmit = async ev => { ev.preventDefault(); try { await api('POST', '/api/stepup', { code: ev.target.code.value }, { noStep: true }); closeModal(); resolve(); } catch (e) { const x = $('#suE'); x.hidden = false; x.textContent = e.message; } };
    });
  });
}

/* ---------------- shell ---------------- */
function navFor() {
  const r = S.me.role;
  if (r === 'student') return [['home', 'My exams'], ['results', 'Results'], ['security', 'Security']];
  if (r === 'super') return [['colleges', 'Colleges'], ['audit', 'Audit log'], ['security', 'Security']];
  if (r === 'admin') return [['overview', 'Overview'], ['monitor', 'Live monitor'], ['exams', 'Exams'], ['bank', 'Question bank'], ['review', 'Review'], ['analytics', 'Analytics'], ['users', 'Accounts'], ['access', 'Access control'], ['college', 'College profile'], ['audit', 'Audit log'], ['security', 'Security']];
  return [['overview', 'Overview'], can('monitor') && ['monitor', 'Live monitor'], can('schedule') && ['exams', 'My exams'], can('bank') && ['bank', 'Question bank'], can('review') && ['review', 'Review'], can('analytics') && ['analytics', 'Analytics'], ['security', 'Security']].filter(Boolean);
}
const IC = { overview: 'M3 3h7v7H3zM14 3h7v4h-7zM14 11h7v10h-7zM3 14h7v7H3z', exams: 'M4 4h16v16H4zM4 9h16M9 4v5', monitor: 'M2 5h20v12H2zM8 21h8M12 17v4', analytics: 'M4 20V10M10 20V4M16 20v-7M22 20H2', review: 'M4 4h12l4 4v12H4zM8 12l3 3 5-6', users: 'M9 11a4 4 0 100-8 4 4 0 000 8zM2 21c0-4 3-6 7-6s7 2 7 6M17 11a3 3 0 100-6M22 21c0-3-2-5-5-5', audit: 'M12 7v5l3 2M12 2a10 10 0 100 20 10 10 0 000-20z', security: 'M12 2l8 4v6c0 5-3.5 9-8 10-4.5-1-8-5-8-10V6z', home: 'M3 11l9-8 9 8v10H3z', results: 'M4 20h16M6 16l4-5 3 3 5-7', access: 'M5 11h14v10H5zM8 11V7a4 4 0 018 0v4M12 15v2', bell: 'M6 8a6 6 0 1112 0c0 7 3 8 3 8H3s3-1 3-8M10 20a2 2 0 004 0', more: 'M5 12h.01M12 12h.01M19 12h.01', hand: 'M8 13V5a1.5 1.5 0 013 0v6M11 11V4a1.5 1.5 0 013 0v7M14 11V6a1.5 1.5 0 013 0v8a7 7 0 01-7 7 6 6 0 01-5-3l-3-5a1.5 1.5 0 012.5-1.6L8 13', scan: 'M3 7V3h4M17 3h4v4M21 17v4h-4M7 21H3v-4M3 12h18', eye: 'M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12zM12 15a3 3 0 100-6 3 3 0 000 6z' };
const icon = k => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${IC[k] || IC.overview}"/></svg>`;
const logo = s => `<svg width="${s}" height="${s}" viewBox="0 0 32 32" aria-hidden="true"><rect x="2" y="2" width="28" height="28" rx="8" fill="#dff1f7"/><circle cx="16" cy="16" r="7.5" fill="none" stroke="#06222e" stroke-width="3"/><circle cx="16" cy="16" r="3" fill="#ff2e7e"/></svg>`;
const head = (t, sub, act = '') => `<div class="head"><div><h1>${t}</h1>${sub ? `<p class="mut">${sub}</p>` : ''}</div><span class="sp"></span><div class="row">${act}</div></div>`;
const kpi = (l, v, cls = '') => `<div class="kpi ${cls}"><span class="mut sm">${l}</span><b>${v}</b></div>`;
const barRows = (items, pink) => `<div class="bars">${items.map(i => `<div class="bar"><span class="lb" title="${esc(i.l)}">${esc(i.l)}</span><span class="tr"><span class="fl ${pink && pink(i) ? 'p' : ''}" style="width:${Math.max(1, Math.min(100, i.v / (i.max || 100) * 100))}%"></span></span><span class="r nw"><b>${esc(i.t ?? r1(i.v))}</b></span></div>`).join('') || '<p class="mut">No data for this filter.</p>'}</div>`;
const colChart = items => { const mx = Math.max(1, ...items.map(i => i.v)); return `<div class="cols">${items.map(i => `<div class="col ${i.hl ? 'hl' : ''}"><i style="height:${i.v / mx * 100}%"><em>${esc(i.t ?? r1(i.v))}</em></i><span class="mut nw">${esc(i.l)}</span></div>`).join('')}</div>`; };

const ROs = [], after = [];
function render() {
  ROs.splice(0).forEach(r => r.disconnect()); after.length = 0; const app = $('#app');
  if (location.hash === '#verify') { app.innerHTML = vVerify(); return; }
  if (!S.me) { app.innerHTML = vLogin(); after.forEach(f => f()); return; }
  if (S.mustChange) { app.innerHTML = vMustChange(); return; }
  if (S.mode === 'check') { app.innerHTML = vCheck(); after.forEach(f => f()); return; }
  if (S.mode === 'lobby') { app.innerHTML = vLobby(); after.forEach(f => f()); return; }
  if (S.mode === 'room') return;
  const role = S.me.role; const nav = navFor(); if (!nav.some(n => n[0] === S.view)) S.view = nav[0][0];
  const V = { overview: role === 'admin' ? vOverview : vExOverview, exams: vExams, builder: vBuilder, monitor: vMonitor, analytics: vAnalytics, review: vReview, users: vUsers, access: vAccess, audit: vAudit, security: vSecurity, home: vHome, results: vResults, colleges: vColleges, bank: vBank, college: vCollege };
  const view = S.view === 'exams' && S.draft ? 'builder' : S.view;
  const bell = isAdmin() || role === 'super' ? `<button class="bell" data-act="bell" aria-label="Security alerts">${icon('bell')}<b id="bellN" ${S.unseen ? '' : 'hidden'}>${S.unseen > 99 ? '99+' : S.unseen}</b></button>` : '';
  const initials = S.me.name.split(/\s+/).filter(w => /^[A-Za-z]/.test(w) && !/^(dr|prof)\.?$/i.test(w)).slice(0, 2).map(w => w[0]).join('').toUpperCase();
  const tabs = nav.slice(0, 4);
  app.innerHTML = `<div class="shell">${S.acting && COL() ? `<div class="imp acting">${COL().logo ? `<img class="clogo" src="${esc(COL().logo)}" width="22" height="22" alt="">` : ''}Managing <b>${esc(COL().name)}</b> as platform administrator <button class="btn sm" data-act="colLeave">← All colleges</button></div>` : ''}${S.real ? `<div class="imp">Read-only view of ${esc(S.me.name)} (${esc(S.me.role)}) — opened from ${esc(S.real.name)}’s admin account <button class="btn sm" data-act="unimp">Return to admin</button></div>` : ''}
  <header class="topbar">${brandMark(28)}<b class="disp">${esc(brandName())}</b><span class="sp"></span>${bell}<button class="avatar" data-act="more" aria-label="Menu">${esc(initials || '•')}</button></header>
  <aside class="rail"><div class="brand">${brandMark(30)}<span title="${esc(COL() ? COL().name : S.cfg.org)}">${esc(brandName())}</span></div>${bell ? `<div class="railbell">${bell}</div>` : ''}<nav class="nav">${nav.map(([k, l]) => `<a href="#" data-act="go" data-v="${k}" class="${S.view === k ? 'on' : ''}" title="${l}">${icon(k)}<span>${l}</span></a>`).join('')}</nav>
  <div class="me"><span class="avatar">${esc(initials || '•')}</span><div class="who"><b>${esc(S.me.name)}</b><span>${esc(role === 'super' ? 'platform admin' : S.acting ? 'platform admin · ' + COL().code : role)}${S.me.year ? ' · Year ' + S.me.year : ''}</span></div><button class="iconbtn" data-act="logout" title="Sign out" aria-label="Sign out"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M15 4h4v16h-4M10 8l-4 4 4 4M6 12h10"/></svg></button></div></aside>
  <main class="main" id="main">${V[view]()}</main>
  <nav class="tabbar">${tabs.map(([k, l]) => `<a href="#" data-act="go" data-v="${k}" class="${S.view === k ? 'on' : ''}">${icon(k)}<span>${l.split(' ')[0]}</span></a>`).join('')}<a href="#" data-act="more" class="${tabs.some(t => t[0] === S.view) ? '' : 'on'}">${icon('more')}<span>More</span></a></nav></div>`;
  after.forEach(f => f());
}

/* ---------------- sign-in ---------------- */
function vLogin() {
  after.push(() => { const f = $('form [name=username]') || $('form [name=code]'); f && f.focus(); });
  const form = S.step === 'totp' ? vTotp() : S.step === 'enroll' ? vEnroll() : vCred();
  return `<main class="login"><section class="lg-art"><div id="lgBrand">${loginBrand()}</div>
  <h1>Exams that watch over themselves.</h1><p>Scheduled, invigilated and analysed from one secure desk. Every answer, timer and rule is enforced by the server — not the browser.</p>
  <svg viewBox="0 0 460 260" role="img" aria-label="An exam sheet being scanned by a camera lens"><rect x="40" y="30" width="230" height="210" rx="14" fill="#0e3b4c"/><rect x="40" y="30" width="230" height="210" rx="14" fill="none" stroke="#2b6276"/>${[0, 1, 2, 3, 4, 5].map(i => `<rect x="66" y="${62 + i * 28}" width="${150 - (i % 3) * 30}" height="9" rx="4" fill="#3f7486"/><circle cx="238" cy="${66 + i * 28}" r="7" fill="${i === 2 ? '#ff2e7e' : 'none'}" stroke="#7fb2c2" stroke-width="2"/>`).join('')}<g class="scan"><rect x="30" y="36" width="250" height="3" fill="#ff2e7e" opacity=".85"/><rect x="30" y="39" width="250" height="26" fill="#ff2e7e" opacity=".08"/></g><circle cx="360" cy="120" r="70" fill="#dff1f7"/><circle cx="360" cy="120" r="44" fill="#06222e"/><circle cx="360" cy="120" r="22" fill="#164a5c"/><circle cx="360" cy="120" r="9" fill="#ff2e7e"/><circle cx="348" cy="106" r="6" fill="#dff1f7" opacity=".7"/><rect x="330" y="196" width="60" height="12" rx="6" fill="#dff1f7"/><rect x="354" y="188" width="12" height="14" fill="#dff1f7"/></svg>
  <p class="sm"><a href="#verify" style="color:#dff1f7">Verify a result certificate →</a> &nbsp;·&nbsp; <a href="https://yashinfotech13.github.io/AI-Proctoring-/" target="_blank" rel="noopener" style="color:#dff1f7">About ProctorX</a></p><p class="sm" style="color:#a9cdd8;margin-top:auto">Powered by <a href="https://yashinfotech13.github.io/Dashboard/" target="_blank" rel="noopener" style="color:#ffc24a">Yash Infotech Pvt. Ltd.</a></p></section>
  <section class="lg-form"><div class="lg-box">${form}</div></section></main>`;
}
const errBox = () => S.err ? `<div class="err" role="alert">${esc(S.err)}</div>` : '';
function vCred() {
  return `<div><h2>Sign in</h2><p class="mut">Password, then a 6-digit code from your authenticator app.</p></div>${errBox()}
  <form data-form="login" class="grid" style="gap:12px">${S.cfg.multi || S.cfg.brand ? `<label class="f">College code<input name="college" value="${esc((S.cfg.brand && S.cfg.brand.code) || S.lcol || '')}" autocapitalize="characters" spellcheck="false" maxlength="12" placeholder="e.g. SIT" style="text-transform:uppercase"><span class="sm mut" style="font-weight:400">${S.cfg.unknownCollege ? '<b style="color:var(--pink)">That college link is not recognised.</b> ' : ''}Given by your college. Platform administrators leave it blank.</span></label>` : ''}<label class="f">Username<input name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required maxlength="64"></label><label class="f">Password<input name="password" type="password" autocomplete="current-password" required maxlength="128"></label><button class="btn pri">Continue</button></form>
  ${S.cfg.demo ? `<div><p class="sm mut">Demo server — tap to fill</p><div class="demo"><button class="btn sm" data-act="fill" data-c="SIT" data-u="admin" data-p="Admin@12345">College admin</button><button class="btn sm" data-act="fill" data-c="SIT" data-u="prof.rao" data-p="Exam@12345">Examiner</button><button class="btn sm" data-act="fill" data-c="SIT" data-u="s301" data-p="Student@123">Student</button><button class="btn sm" data-act="fill" data-c="" data-u="owner" data-p="Owner@12345">Platform owner</button><button class="btn sm" data-act="fill" data-c="GCE" data-u="admin" data-p="Admin@12345">2nd college</button></div></div>` : ''}`;
}
const demoCodeBox = () => S.cfg.demo ? `<div class="otpcard"><svg class="ring" viewBox="0 0 44 44"><circle cx="22" cy="22" r="18" fill="none" stroke="var(--line)" stroke-width="4"/><circle id="ring" cx="22" cy="22" r="18" fill="none" stroke="#ff2e7e" stroke-width="4" stroke-dasharray="113" stroke-linecap="round" transform="rotate(-90 22 22)"/></svg><div><span class="sm mut">Demo authenticator (demo servers only)</span><br><b id="demoCode">······</b></div></div>` : '';
const codeInput = '<label class="f">6-digit code<input name="code" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="••••••" style="font-size:24px;letter-spacing:8px;text-align:center" required></label>';
function vTotp() { return `<div><h2>Two-factor check</h2><p class="mut">Open your authenticator app and enter the code for ${esc(S.cfg.org)}.</p></div>${errBox()}<form data-form="totp" class="grid" style="gap:12px">${codeInput}<button class="btn pri">Verify and sign in</button><button type="button" class="btn ghost" data-act="back">Back</button></form>${demoCodeBox()}`; }
function vEnroll() {
  const k = S.enroll;
  return `<div><h2>Set up two-factor sign-in</h2><p class="mut">Every account needs an authenticator app. This takes one minute and only happens once.</p></div>${errBox()}
  <ol class="sm" style="padding-left:20px;margin:0;display:grid;gap:6px"><li>Install Google Authenticator, Microsoft Authenticator or Authy.</li><li>Choose <b>Enter a setup key</b> (time-based) and type this key — or on this phone, <a href="${esc(k.uri)}">open it in your authenticator</a>.</li><li>Enter the 6-digit code it shows.</li></ol>
  <div class="code" style="font-size:19px">${esc(k.secret.match(/.{1,4}/g).join(' '))}</div>
  <form data-form="enroll" class="grid" style="gap:12px">${codeInput}<button class="btn pri">Confirm and sign in</button><button type="button" class="btn ghost" data-act="back">Back</button></form>${demoCodeBox()}`;
}
function vMustChange() {
  return `<main class="verify"><div class="row">${logo(32)}<b class="disp" style="font-size:20px">${esc(S.cfg.org)}</b></div><h1>Choose your own password</h1><p class="mut">Your account was given a temporary password. Pick a new one to continue — at least 10 characters with letters and a number.</p>
  <form data-form="pw" class="card grid" style="gap:12px"><label class="f">Temporary password<input type="password" name="old" autocomplete="current-password" required></label><label class="f">New password<input type="password" name="nw" autocomplete="new-password" minlength="10" required></label><label class="f">New password again<input type="password" name="nw2" autocomplete="new-password" minlength="10" required></label><button class="btn pri">Save and continue</button></form><button class="btn ghost" data-act="logout">Sign out</button></main>`;
}
async function demoTick() {
  if (!S.cfg.demo || S.me || !S.ticket || !['totp', 'enroll'].includes(S.step)) return;
  try { const r = await api('GET', '/api/demo/totp?ticket=' + encodeURIComponent(S.ticket), null, { quiet: true }); const c = $('#demoCode'); if (c) c.textContent = r.code; const g = $('#ring'); if (g) g.setAttribute('stroke-dashoffset', String(113 * (1 - Math.min(30, r.validFor) / 30))); } catch { }
}
function vVerify() {
  return `<main class="verify"><div class="row">${logo(32)}<b class="disp" style="font-size:20px">${esc(S.cfg.org)}</b><span class="sp"></span><a class="btn ghost sm" href="#">Back</a></div><h1>Verify a result certificate</h1><p class="mut">Every submitted exam carries a signed certificate code. Enter it to confirm the result is genuine and unchanged.</p>
  <form data-form="verify" class="card grid" style="gap:12px"><label class="f">Certificate code<input name="code" placeholder="XXXXX-XXXXX-XXXXX-XXXXX" autocapitalize="characters" spellcheck="false" required maxlength="30"></label><button class="btn pri">Verify</button></form><div id="vres"></div></main>`;
}

/* ---------------- admin overview ---------------- */
const finished = () => D.attempts.filter(a => FINAL.has(a.status));
const needsReview = a => FINAL.has(a.status) && !a.review && (a.integrity < 70 || aqsOf(a).some(q => q.type === 'short'));
function vOverview() {
  const ex = D.exams, at = finished(); const live = ex.filter(e => exStatus(e) === 'live'), up = ex.filter(e => exStatus(e) === 'upcoming').sort((a, b) => a.start - b.start);
  const pend = D.attempts.filter(needsReview).length; const sitting = D.attempts.filter(a => a.status === 'in-progress').length; const on = D.online || [];
  const recent = D.attempts.flatMap(a => (a.violations || []).filter(v => v.type !== 'info').map(v => ({ ...v, a }))).sort((x, y) => y.t - x.t).slice(0, 7);
  return head('Good to see you, ' + esc(S.me.name.split(' ')[0]), 'Everything across the institution, at one desk.', `<button class="btn pri" data-act="newExam">Schedule exam</button><button class="btn" data-act="go" data-v="monitor">Open live monitor</button>`) +
    `<div class="grid g4">${kpi('Candidates sitting now', sitting)}${kpi('Exams open now', live.length)}${kpi('Students', (D.users || []).filter(u => u.role === 'student').length)}${kpi('Average score', r1(avg(at.map(a => a.pct))) + '%')}${kpi('Awaiting review', pend, pend ? 'bad' : '')}</div>
  <div class="grid g2"><div class="card"><h3>Schedule</h3><div class="sched">${[...live, ...up].slice(0, 6).map(e => `<div class="it"><div class="tm">${fmtT(e.start)}<small>${fmtDay(e.start)}</small></div><div><b>${esc(e.title)}</b><div class="sm mut">Year ${e.year} · Sem ${e.sem} · ${e.duration} min · ${esc((byU(e.examinerId) || {}).name || '')}${e.requireAdmit ? ' · lobby' : ''}${e.accessCode ? ' · access code' : ''}</div></div><div>${stChip(exStatus(e))}</div></div>`).join('') || '<p class="mut">Nothing scheduled.</p>'}</div></div>
  <div class="card"><h3>Signed in right now</h3>${on.length ? `<div class="sched">${on.map(p => `<div class="it"><div class="tm" style="font-size:15px">${esc(p.role)}</div><div><b>${esc(p.name)}</b><div class="sm mut">${p.imp ? 'viewing as ' + esc(p.imp) : 'on ' + esc(p.view || 'home')} · ${esc(p.ip)}</div></div><div><span class="chip ok"><span class="dot"></span>online</span></div></div>`).join('')}</div>` : '<p class="mut">No one else is signed in.</p>'}
  <h3 style="margin-top:18px">Security alerts</h3><div class="alerts">${S.alerts.slice(0, 4).map(a => `<div class="al"><span class="chip ${a.sev === 'high' ? 'bad' : 'warn'}">${esc(a.kind === 'download' ? 'Download attempt' : a.kind === 'denied' ? 'Denied' : a.kind)}</span><span>${esc(a.text)}</span><span class="t">${fmtD(a.t)}</span></div>`).join('') || '<p class="mut sm">None. Blocked downloads, prints and permission refusals appear here.</p>'}</div>
  <h3 style="margin-top:18px">Latest integrity alerts</h3><div class="alerts">${recent.map(r => `<div class="al"><span class="chip bad">${esc(vl(r.type))}</span><span>${esc((byU(r.a.studentId) || {}).name)} · ${esc((byE(r.a.examId) || {}).title || '')}</span><span class="t">${fmtD(r.t)}</span></div>`).join('') || '<p class="mut">None.</p>'}</div></div></div>`;
}
function vExOverview() {
  const ex = D.exams.slice().sort((a, b) => b.start - a.start); const at = finished(); const pend = at.filter(needsReview);
  return head('Hello, ' + esc(S.me.name), 'Your exams, your candidates, your review queue.', `<button class="btn pri" data-act="go" data-v="monitor">Invigilate live</button>`) +
    `<div class="grid g4">${kpi('My exams', ex.length)}${kpi('Live now', ex.filter(e => exStatus(e) === 'live').length)}${kpi('Waiting for my review', pend.length, pend.length ? 'bad' : '')}${kpi('Average integrity', r1(avg(at.map(a => a.integrity))))}</div>
  <div class="card"><h3>My exams</h3><div class="scroll"><table class="stack"><thead><tr><th>Exam</th><th>When</th><th>Status</th><th>Access</th><th class="r">Attempts</th><th class="r">Avg</th></tr></thead><tbody>${ex.map(e => { const a = at.filter(x => x.examId === e.id); return `<tr><td><b>${esc(e.title)}</b><div class="sm mut">Year ${e.year} · Sem ${e.sem}</div></td><td class="nw">${fmtD(e.start)}</td><td>${stChip(exStatus(e))}</td><td class="sm">${e.accessCode ? 'Code <b>' + esc(e.accessCode) + '</b>' : '—'}${e.requireAdmit ? '<br>Lobby on' : ''}</td><td class="r">${a.length}</td><td class="r">${a.length ? r1(avg(a.map(x => x.pct))) + '%' : '—'}</td></tr>`; }).join('')}</tbody></table></div></div>`;
}

/* ---------------- exams ---------------- */
function vExams() {
  const f = S.exf; let ex = D.exams.slice().sort((a, b) => b.start - a.start); if (!isAdmin()) ex = ex.filter(e => e.examinerId === S.me.id); if (f !== 'all') ex = ex.filter(e => exStatus(e) === f);
  return head('Exams & schedule', 'Each exam carries its own security rules. Answer keys never leave the server.', `<button class="btn pri" data-act="newExam">Schedule exam</button>`) +
    `<div class="tabs">${['all', 'live', 'upcoming', 'closed'].map(k => `<button class="${f === k ? 'on' : ''}" data-act="exf" data-v="${k}">${k[0].toUpperCase() + k.slice(1)}</button>`).join('')}</div>
  <div class="card scroll"><table class="stack"><thead><tr><th>Exam</th><th>Starts</th><th>Security</th><th>Status</th><th class="r">Attempts</th><th></th></tr></thead><tbody>${ex.map(e => { const n = D.attempts.filter(a => a.examId === e.id).length; return `<tr><td><b>${esc(e.title)}</b><div class="sm mut">${esc(e.code)} · Year ${e.year} · Sem ${e.sem} · ${esc((byU(e.examinerId) || {}).name || '')}</div></td><td class="nw">${fmtD(e.start)}<div class="sm mut">${e.duration} min</div></td><td class="sm">${e.maxTabs ? e.maxTabs + ' tab switch' + (e.maxTabs === 1 ? '' : 'es') : '<b>no tab switching</b>'} · ${e.camera ? 'camera (' + (e.camWarnings ?? 3) + ' warnings)' : 'no camera'}${e.mic ? ' · mic' : ''}${e.requireAdmit ? ' · lobby' : ''}${e.accessCode ? ' · code' : ''}${(e.ipAllow || []).length ? ' · IP lock' : ''}${e.pick ? ' · ' + e.pick + ' of ' + e.questions.length + ' drawn' : ''}${[...new Set(e.questions.map(q => q.type))].length > 1 ? ' · mixed paper' : ''}${e.questions.some(q => q.type === 'code') ? ' · programming' : ''}${(e.draw || []).length ? ' · random paper from bank (' + e.draw.reduce((s, r) => s + r.count, 0) + ' per student)' : ''}${e.screen ? ' · screen' : ''}${e.roomScan === 'checkin' ? ' · room scan' : ''}${(e.proctors || []).length ? ' · +' + e.proctors.length + ' proctor' : ''}</td><td>${stChip(exStatus(e))}</td><td class="r">${n}</td><td><div class="row" style="justify-content:flex-end"><button class="btn sm" data-act="editExam" data-id="${e.id}">Edit</button><button class="btn sm" data-act="cloneExam" data-id="${e.id}">Clone</button><button class="btn sm" data-act="exAnalytics" data-id="${e.id}">Results</button>${isAdmin() ? `<button class="btn sm ghost" data-act="delExam" data-id="${e.id}">Delete</button>` : ''}</div></td></tr>`; }).join('') || '<tr><td colspan="6" class="mut">No exams in this view.</td></tr>'}</tbody></table></div>`;
}
function newDraft() { const t = new Date(now() + DAY); t.setMinutes(0, 0, 0); const ex = (D.users || []).find(u => u.role === 'examiner'); const sb = ((S.bank && S.bank.subjects) || []).find(s => s.count) || ((S.bank && S.bank.subjects) || [])[0]; return { draw: [], ...(sb ? { subject: sb.s, code: sb.code, year: sb.y || 1, sem: sb.sem || 1 } : {}), camWarnings: 3, camAction: 'submit', id: null, title: '', subject: 'Database Systems', code: 'CS301', year: 3, sem: 5, startStr: localInput(t.getTime()), duration: 45, window: 30, maxTabs: 0, onExceed: 'submit', camera: true, mic: true, fullscreen: true, shuffle: true, negative: 0, passPct: 40, showAnswers: true, release: 'instant', examinerId: ex ? ex.id : '', pick: 0, requireAdmit: false, accessCode: '', ipAllow: '', screen: false, roomScan: 'none', proctors: [], practice: true, matchPct: 80, codePct: 80, belowMatch: 'partial', questions: [] }; }
function vBuilder() {
  const d = S.draft; const exs = (D.users || []).filter(u => u.role === 'examiner'); const tot = d.questions.reduce((s, q) => s + (+q.marks || 0), 0); const subs = S.bank ? S.bank.subjects : [];
  const fld = (l, k, t = 'text', x = '') => `<label class="f">${l}<input type="${t}" data-k="${k}" value="${esc(d[k])}" ${x}></label>`;
  const cb = (l, k) => `<label class="cb"><input type="checkbox" data-k="${k}" ${d[k] ? 'checked' : ''}>${l}</label>`;
  return head(d.id ? 'Edit exam' : 'Schedule an exam', 'Set the paper, the time and how strictly it is invigilated.', `<button class="btn ghost" data-act="cancelDraft">Cancel</button><button class="btn pri" data-act="saveExam">Save & schedule</button>`) +
    `<div class="grid g2"><div class="card grid" style="gap:14px"><h3>Paper</h3>${fld('Title', 'title', 'text', 'maxlength="120" placeholder="e.g. Database Systems — Quiz 4"')}
   <label class="f">Subject<input data-k="subject" list="subjList" value="${esc(d.subject)}"><datalist id="subjList">${subs.map(s => `<option value="${esc(s.s)}">`).join('')}</datalist></label>
   <div class="grid g3">${fld('Code', 'code')}${fld('Year', 'year', 'number', 'min="1" max="6"')}${fld('Semester', 'sem', 'number', 'min="1" max="12"')}</div>
   ${isAdmin() ? `<label class="f">Examiner<select data-k="examinerId">${exs.map(u => `<option value="${u.id}" ${u.id === d.examinerId ? 'selected' : ''}>${esc(u.name)}</option>`).join('')}</select></label>` : ''}
   ${exs.length > 1 ? `<fieldset class="f"><legend>Co-proctors (can also watch this exam)</legend><div class="row">${exs.filter(u => u.id !== d.examinerId).map(u => `<label class="cb"><input type="checkbox" data-pr="${u.id}" ${(d.proctors || []).includes(u.id) ? 'checked' : ''}>${esc(u.name)}</label>`).join('')}</div></fieldset>` : ''}</div>
  <div class="card grid" style="gap:14px"><h3>Time</h3>${fld('Opens at', 'startStr', 'datetime-local')}<div class="grid g3">${fld('Duration (min)', 'duration', 'number', 'min="5"')}${fld('Start window (min)', 'window', 'number', 'min="5"')}${fld('Pass mark %', 'passPct', 'number', 'min="0" max="100"')}</div><p class="sm mut">The server enforces the clock: answers after the deadline are refused and the attempt closes itself, even if the student’s browser is closed.</p></div></div>
  <div class="card grid" style="gap:12px"><h3>Entry security</h3><div class="grid g3">${fld('Access code (announce in the hall)', 'accessCode', 'text', 'maxlength="40" placeholder="Leave blank for none"')}<label class="f">Allowed networks (IP or prefix like 10.20.)<input data-k="ipAllow" value="${esc(d.ipAllow)}" placeholder="Leave blank for anywhere"></label><label class="f">Draw questions per candidate<input type="number" min="0" data-k="pick" value="${d.pick}"><span class="sm mut" style="font-weight:400">0 = all ${d.questions.length}</span></label></div>
   <div class="grid g3">${cb('System check + practice round required before the exam', 'practice')}${cb('Share entire screen (computers only) — proctors can watch it', 'screen')}<label class="f">Room scan<select data-k="roomScan"><option value="none" ${d.roomScan !== 'checkin' ? 'selected' : ''}>Only when a proctor asks</option><option value="checkin" ${d.roomScan === 'checkin' ? 'selected' : ''}>Required at check-in, and when asked</option></select></label></div>
   <div class="grid g3">${cb('Lobby: a proctor checks the ID photo and admits each candidate', 'requireAdmit')}${cb('Shuffle questions and options per candidate', 'shuffle')}<label class="row" style="gap:8px"><input type="button" class="btn sm" data-act="genCode" value="Generate a code"></label></div></div>
  <div class="card grid" style="gap:12px"><h3>Proctoring rules</h3><div class="grid g3"><label class="f">Tab switches allowed<input type="number" min="0" max="50" data-k="maxTabs" value="${d.maxTabs}"><span class="sm mut" style="font-weight:400">${+d.maxTabs === 0 ? '0 = no tab switching: the first switch ' + (d.onExceed === 'submit' ? 'closes the exam' : 'flags it') : 'Each switch shows the student how many remain'}</span></label><label class="f">When the limit is passed<select data-k="onExceed"><option value="submit" ${d.onExceed === 'submit' ? 'selected' : ''}>Submit the exam automatically</option><option value="flag" ${d.onExceed === 'flag' ? 'selected' : ''}>Let them continue, flag for review</option></select></label><label class="f">Negative marking<select data-k="negative">${[0, .25, .5].map(v => `<option value="${v}" ${+d.negative === v ? 'selected' : ''}>${v ? '−' + v * 100 + '% of marks' : 'None'}</option>`).join('')}</select></label></div>
   ${d.camera ? `<div class="grid g3"><label class="f">Camera warnings allowed<input type="number" min="0" max="20" data-k="camWarnings" value="${d.camWarnings ?? 3}"><span class="sm mut" style="font-weight:400">Camera off, covered, frozen, face missing or another person each count as one warning</span></label><label class="f">After the last warning<select data-k="camAction"><option value="submit" ${d.camAction !== 'flag' ? 'selected' : ''}>Close the exam automatically</option><option value="flag" ${d.camAction === 'flag' ? 'selected' : ''}>Let them continue, flag for review</option></select></label></div>` : ''}
   <div class="grid g3">${cb('Camera required — face, people and gaze checks', 'camera')}${cb('Microphone — voice and noise detection', 'mic')}${cb('Lock to full screen', 'fullscreen')}${cb('Show correct answers after the exam closes', 'showAnswers')}<label class="f">Release marks<select data-k="release"><option value="instant" ${d.release === 'instant' ? 'selected' : ''}>As soon as they submit</option><option value="after-review" ${d.release === 'after-review' ? 'selected' : ''}>Only after the examiner reviews</option></select></label></div></div>
  <div class="card grid" style="gap:12px"><h3>Marking: written answers and programs</h3><div class="grid g3">
   <label class="f">Written answers: full marks at a match of<span class="pctin"><input type="number" min="10" max="100" data-k="matchPct" value="${d.matchPct ?? 80}"><b>%</b></span><span class="sm mut" style="font-weight:400">Compared with the model answer you write for each question</span></label>
   <label class="f">Programs: full marks when tests passed reach<span class="pctin"><input type="number" min="10" max="100" data-k="codePct" value="${d.codePct ?? 80}"><b>%</b></span><span class="sm mut" style="font-weight:400">Every test runs, including hidden ones</span></label>
   <label class="f">Below that<select data-k="belowMatch"><option value="partial" ${d.belowMatch !== 'zero' ? 'selected' : ''}>Partial marks in proportion</option><option value="zero" ${d.belowMatch === 'zero' ? 'selected' : ''}>Zero marks</option></select><span class="sm mut" style="font-weight:400">${d.belowMatch === 'zero' ? `Under ${d.matchPct ?? 80}% scores 0` : `e.g. a ${Math.round((d.matchPct ?? 80) * 0.75)}% match earns 75% of the marks`}</span></label></div>
   <p class="sm mut" style="margin:0">Examiners can always adjust any mark in review. Objective questions (single or multiple choice, true/false, numeric, fill in the blank) are marked exactly.</p></div>
  ${drawEditor(d)}${qEditor(d)}`;
}
function setDraft(el) {
  const d = S.draft; if (!d) return; const k = el.dataset.k, p = k.split(':'); const v = el.type === 'checkbox' ? el.checked : el.type === 'number' ? +el.value : el.value;
  if (p[0] === 'q') { const q = d.questions[+p[1]]; if (!q) return; setQ(q, p, el, v); }
  else { d[k] = k === 'negative' ? +v : v; if (['camera', 'maxTabs', 'onExceed', 'belowMatch'].includes(k)) render(); if (k === 'subject' && S.bank) { const sb = S.bank.subjects.find(s => s.s === v); if (sb) { d.code = sb.code; d.year = sb.y; d.sem = sb.sem; render(); } } }
}

/* ---------------- paper builder: every question type ---------------- */
const QT = { mcq: 'Multiple choice', msq: 'Multiple select', tf: 'True / False', num: 'Numeric', fill: 'Fill in the blank', short: 'Written answer', code: 'Programming' };
const QTI = { mcq: '◉', msq: '☑', tf: '⊤', num: '#', fill: '▭', short: '¶', code: '</>' };
function blankQ(t) {
  const langs = Object.keys((S.bank && S.bank.runner && S.bank.runner.languages) || { python: 1 });
  return { mcq: { type: 'mcq', text: '', options: ['', '', '', ''], answer: 0, marks: 2 }, msq: { type: 'msq', text: '', options: ['', '', '', ''], answers: [], marks: 2 }, tf: { type: 'tf', text: '', options: ['True', 'False'], answer: 0, marks: 1 }, num: { type: 'num', text: '', answer: '', tol: 0, unit: '', marks: 2 }, fill: { type: 'fill', text: '', accepted: [], cs: false, marks: 1 }, short: { type: 'short', text: '', model: '', keywords: [], marks: 4 }, code: { type: 'code', text: '', lang: langs[0] || 'python', timeLimit: 2, starter: '', model: '', tests: [{ input: '', output: '', hidden: false }], marks: 6 } }[t];
}
function qEditor(d) {
  const tot = d.questions.reduce((s, q) => s + (+q.marks || 0), 0); const counts = {}; d.questions.forEach(q => counts[q.type] = (counts[q.type] || 0) + 1);
  const langs = (S.bank && S.bank.runner && S.bank.runner.languages) || {};
  const qhtml = (q, i) => {
    const k = (f) => `q:${i}:${f}`; let body = '';
    if (q.type === 'mcq' || q.type === 'msq') body = q.options.map((o, j) => `<div class="opt"><input type="${q.type === 'mcq' ? 'radio' : 'checkbox'}" name="ans${i}" data-k="${k(q.type === 'mcq' ? 'ans:' + j : 'ansm:' + j)}" ${q.type === 'mcq' ? (q.answer === j ? 'checked' : '') : ((q.answers || []).includes(j) ? 'checked' : '')} aria-label="Correct: option ${j + 1}"><input data-k="${k('opt:' + j)}" value="${esc(o)}" placeholder="Option ${String.fromCharCode(65 + j)}">${q.options.length > 2 ? `<button class="iconx" data-act="rmOpt" data-i="${i}" data-j="${j}" aria-label="Remove option">×</button>` : ''}</div>`).join('') + `<div class="row"><p class="sm mut" style="margin:0">${q.type === 'mcq' ? 'Select the one correct option.' : 'Tick every correct option. Partial marks for partly right; any wrong tick scores as wrong.'}</p><span class="sp"></span>${q.options.length < 8 ? `<button class="btn sm ghost" data-act="addOpt" data-i="${i}">+ Option</button>` : ''}</div>`;
    else if (q.type === 'tf') body = `<div class="row">${['True', 'False'].map((o, j) => `<label class="cb tfopt"><input type="radio" name="ans${i}" data-k="${k('ans:' + j)}" ${q.answer === j ? 'checked' : ''}> ${o} is correct</label>`).join('')}</div>`;
    else if (q.type === 'num') body = `<div class="grid g3"><label class="f">Correct answer<input inputmode="decimal" data-k="${k('answer')}" value="${esc(q.answer)}"></label><label class="f">Allowed ± tolerance<input type="number" step="any" min="0" data-k="${k('tol')}" value="${q.tol || 0}"></label><label class="f">Unit (optional)<input data-k="${k('unit')}" value="${esc(q.unit || '')}" placeholder="e.g. cm, kg"></label></div>`;
    else if (q.type === 'fill') body = `<label class="f">Accepted answers — separate alternatives with |<input data-k="${k('accepted')}" value="${esc((q.accepted || []).join(' | '))}" placeholder="e.g. DISTINCT | distinct keyword"></label><label class="cb"><input type="checkbox" data-k="${k('cs')}" ${q.cs ? 'checked' : ''}> Case-sensitive</label><p class="sm mut" style="margin:0">Write ____ in the question where the blank goes.</p>`;
    else if (q.type === 'short') body = `<label class="f">Model answer — students matching ${d.matchPct ?? 80}% or more get full marks<textarea data-k="${k('model')}" style="min-height:90px" placeholder="Write the ideal answer in full sentences">${esc(q.model || '')}</textarea></label><label class="f">Key terms (optional, comma separated) — weigh in the match<input data-k="${k('kw')}" value="${esc((q.keywords || []).join(', '))}"></label>${!q.model ? '<p class="sm" style="color:var(--warn);margin:0">Without a model answer, only the key terms are used and the examiner should confirm the mark.</p>' : ''}`;
    else if (q.type === 'code') body = `<div class="grid g3"><label class="f">Language<select data-k="${k('lang')}">${Object.entries(langs).map(([v, l]) => `<option value="${v}" ${q.lang === v ? 'selected' : ''}>${esc(l)}</option>`).join('') || '<option>No compilers found on the server</option>'}</select></label><label class="f">Time limit per test (seconds)<input type="number" min="1" max="10" data-k="${k('timeLimit')}" value="${q.timeLimit || 2}"></label><div class="f"><span>Full marks at </span><b class="big">${d.codePct ?? 80}% tests passed</b></div></div>
     <label class="f">Starter code shown to students<textarea class="mono" data-k="${k('starter')}" spellcheck="false" style="min-height:110px">${esc(q.starter || '')}</textarea></label>
     <label class="f">Model solution (never shown to students — used to fill and check expected outputs)<textarea class="mono" data-k="${k('model')}" spellcheck="false" style="min-height:110px">${esc(q.model || '')}</textarea></label>
     <div class="tests"><div class="row"><b>Test cases</b><span class="chip">${q.tests.length} · ${q.tests.filter(t => t.hidden).length} hidden</span><span class="sp"></span><button class="btn sm" data-act="addTest" data-i="${i}">+ Test</button><button class="btn sm" data-act="fillOut" data-i="${i}" ${q.model ? '' : 'disabled'}>Fill outputs from model</button><button class="btn sm pri" data-act="checkModel" data-i="${i}" ${q.model ? '' : 'disabled'}>▶ Check model</button></div>
     ${q.tests.map((t, j) => `<div class="testrow"><span class="tn">${j + 1}</span><label class="f">Input<textarea class="mono" data-k="${k('t:' + j + ':input')}" spellcheck="false">${esc(t.input)}</textarea></label><label class="f">Expected output<textarea class="mono" data-k="${k('t:' + j + ':output')}" spellcheck="false">${esc(t.output)}</textarea></label><div class="tctl"><label class="cb"><input type="checkbox" data-k="${k('t:' + j + ':hidden')}" ${t.hidden ? 'checked' : ''}> Hidden</label>${q.tests.length > 1 ? `<button class="iconx" data-act="rmTest" data-i="${i}" data-j="${j}" aria-label="Remove test">×</button>` : ''}${t._res ? `<span class="chip ${t._res === 'ok' ? 'ok' : 'bad'}">${t._res === 'ok' ? 'model passes' : esc(t._res)}</span>` : ''}</div></div>`).join('')}
     <p class="sm mut" style="margin:0">Visible tests are shown to students and used by their Run button. Hidden tests only run when the exam is submitted. Output is compared line by line, ignoring trailing spaces.</p></div>`;
    return `<div class="qcard qt-${q.type}"><div class="row"><span class="qbadge">${esc(QTI[q.type])}</span><b>Q${i + 1}</b><select data-k="${k('type')}" style="width:auto">${Object.entries(QT).map(([v, l]) => `<option value="${v}" ${q.type === v ? 'selected' : ''}>${l}</option>`).join('')}</select><label class="row sm" style="gap:6px">Marks<input type="number" min="0" data-k="${k('marks')}" value="${q.marks}" style="width:80px"></label><input data-k="${k('section')}" value="${esc(q.section || '')}" placeholder="Section (e.g. Part A)" style="width:180px"><span class="sp"></span><button class="btn sm ghost" data-act="mvQ" data-i="${i}" data-d="-1" aria-label="Move up">↑</button><button class="btn sm ghost" data-act="mvQ" data-i="${i}" data-d="1" aria-label="Move down">↓</button><button class="btn sm ghost" data-act="dupQ" data-i="${i}">Duplicate</button><button class="btn sm ghost" data-act="rmQ" data-i="${i}">Remove</button></div>
   <textarea data-k="${k('text')}" style="min-height:64px" placeholder="${q.type === 'code' ? 'Describe the task: what the program reads and what it must print' : 'Question text'}">${esc(q.text)}</textarea>${body}
   <div class="qmeta"><select data-k="${k('bloom')}" aria-label="Bloom's level"><option value="">Bloom —</option>${BLOOM.map(([l, n]) => `<option value="${l}" ${q.bloom === l ? 'selected' : ''}>${l} ${n}</option>`).join('')}</select><input data-k="${k('co')}" value="${esc(q.co || '')}" placeholder="CO (e.g. CO2)" aria-label="Course outcome"><input data-k="${k('po')}" value="${esc(Array.isArray(q.po) ? q.po.join(', ') : q.po || '')}" placeholder="PO1, PO2" aria-label="Programme outcomes"><select data-k="${k('difficulty')}" aria-label="Difficulty"><option value="">Level —</option>${DIFFS.map(x => `<option ${q.difficulty === x ? 'selected' : ''}>${x}</option>`).join('')}</select><input data-k="${k('topic')}" value="${esc(q.topic || '')}" placeholder="Unit / topic" aria-label="Unit or topic"></div></div>`;
  };
  return `<div class="card grid" style="gap:14px"><div class="row"><h3 style="margin:0">Question paper</h3><span class="chip">${d.questions.length} questions · ${tot} marks</span>${Object.entries(counts).map(([t, n]) => `<span class="chip">${n} ${QT[t].toLowerCase()}</span>`).join('')}</div>
  <div class="addbar"><span class="sm mut">Add:</span>${Object.entries(QT).map(([t, l]) => `<button class="btn sm" data-act="addQ" data-t="${t}"><span class="qbadge sm">${esc(QTI[t])}</span>${l}</button>`).join('')}</div>
  <div class="addbar"><span class="sm mut">Start from a template:</span><button class="btn sm" data-act="tpl" data-t="objective">Objective paper</button><button class="btn sm" data-act="tpl" data-t="subjective">Subjective paper</button><button class="btn sm" data-act="tpl" data-t="code">Programming paper</button><button class="btn sm pri" data-act="tpl" data-t="mixed">Mixed paper (all types)</button><button class="btn sm" data-act="bankQ">Import ${esc(d.code)} bank</button></div>
  ${d.questions.map(qhtml).join('') || '<p class="mut">No questions yet. Add any mix of objective, subjective and programming questions, or start from a template.</p>'}</div>`;
}
function setQ(q, p, el, v) {
  const f = p[2];
  if (f === 'opt') q.options[+p[3]] = v;
  else if (f === 'ans') q.answer = +p[3];
  else if (f === 'ansm') { const j = +p[3]; const s0 = new Set(q.answers || []); if (el.checked) s0.add(j); else s0.delete(j); q.answers = [...s0].sort(); }
  else if (f === 'kw') q.keywords = String(v).split(',').map(x => x.trim()).filter(Boolean);
  else if (f === 'accepted') q.accepted = String(v).split('|').map(x => x.trim()).filter(Boolean);
  else if (f === 't') { const t = q.tests[+p[3]]; t[p[4]] = p[4] === 'hidden' ? el.checked : v; delete t._res; if (p[4] === 'hidden') render(); }
  else if (f === 'type') { const nq = blankQ(v); nq.text = q.text; nq.marks = q.marks; nq.section = q.section; if ((v === 'mcq' || v === 'msq') && q.options && q.type !== 'tf') nq.options = q.options; Object.keys(q).forEach(x => delete q[x]); Object.assign(q, nq); render(); }
  else if (f === 'marks' || f === 'tol' || f === 'timeLimit') q[f] = +v;
  else if (f === 'cs') q.cs = el.checked;
  else { q[f] = v; if (f === 'model' && q.type === 'code') { const b = document.querySelector(`[data-act=fillOut][data-i="${p[1]}"]`); if (b) b.disabled = !v; const c = document.querySelector(`[data-act=checkModel][data-i="${p[1]}"]`); if (c) c.disabled = !v; } }
}

/* ---------------- accounts ---------------- */
function vUsers() {
  const q = S.uf.toLowerCase(); const list = (D.users || []).filter(u => !q || (u.name + ' ' + u.username + ' ' + u.role + ' year ' + (u.year || '')).toLowerCase().includes(q));
  return head('Accounts', 'Every account uses a password plus an authenticator app. Sensitive actions ask for a fresh code.', `<button class="btn pri" data-act="addUser">Add account</button>`) +
    `<input placeholder="Search by name, username, role or “year 3”" data-uf="1" value="${esc(S.uf)}" aria-label="Search accounts">
  <div class="card scroll"><table class="stack"><thead><tr><th>Name</th><th>Role</th><th>Class</th><th>Security</th><th></th></tr></thead><tbody>${list.slice(0, 80).map(u => `<tr><td><b>${esc(u.name)}</b><div class="sm mut">${esc(u.username)}${u.lastLogin ? ' · last in ' + rel(u.lastLogin) : ''}</div></td><td>${esc(u.role)}</td><td class="sm">${u.year ? 'Year ' + u.year + ' · Sem ' + u.sem : esc(u.dept || '')}${u.extra ? ' · +' + u.extra + '% time' : ''}</td><td><div class="row" style="gap:4px">${u.active ? '' : '<span class="chip bad">Disabled</span>'}${u.locked ? '<span class="chip bad">Locked</span>' : ''}${u.enrolled ? '<span class="chip ok">2FA on</span>' : '<span class="chip warn">2FA pending</span>'}${u.mustChange ? '<span class="chip warn">Temp password</span>' : ''}</div></td><td><div class="row" style="justify-content:flex-end">${u.id !== S.me.id ? `<button class="btn sm pri" data-act="imp" data-id="${u.id}">Open account</button>` : ''}<button class="btn sm" data-act="editUser" data-id="${u.id}">Edit</button><button class="btn sm" data-act="userMore" data-id="${u.id}">More</button></div></td></tr>`).join('')}</tbody></table>${list.length > 80 ? `<p class="mut sm">Showing 80 of ${list.length}. Refine the search to see more.</p>` : ''}</div>`;
}
function userForm(u) {
  u = u || { role: 'student', year: 1, sem: 1, extra: 0, dept: '' };
  return `<h2>${u.id ? 'Edit account' : 'Add account'}</h2><form data-form="user" class="grid" style="gap:12px"><input type="hidden" name="id" value="${esc(u.id || '')}">
  <div class="grid g2"><label class="f">Full name<input name="name" value="${esc(u.name || '')}" required maxlength="80"></label><label class="f">Username<input name="username" value="${esc(u.username || '')}" required pattern="[a-z0-9._\\-]{3,32}" ${u.id ? 'readonly' : ''}></label></div>
  <div class="grid g3"><label class="f">Role<select name="role">${['student', 'examiner', 'admin'].map(r => `<option ${u.role === r ? 'selected' : ''}>${r}</option>`).join('')}</select></label><label class="f">Year<input name="year" type="number" min="1" max="6" value="${u.year || 1}"></label><label class="f">Semester<input name="sem" type="number" min="1" max="12" value="${u.sem || 1}"></label></div>
  <div class="grid g2"><label class="f">Department<input name="dept" value="${esc(u.dept || '')}" maxlength="60"></label><label class="f">Extra time %<input name="extra" type="number" min="0" max="100" value="${u.extra || 0}"></label></div>
  <label class="f">${u.id ? 'Set a new temporary password (optional)' : 'Temporary password'}<input name="password" type="password" autocomplete="new-password" ${u.id ? '' : 'required'} minlength="10"><span class="sm mut" style="font-weight:400">They must change it and set up an authenticator at first sign-in.</span></label>
  <div class="row"><span class="sp"></span><button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn pri">Save account</button></div></form>`;
}

/* ---------------- live monitor (server-sent events) ---------------- */
let ES = null, wallT = 0;
function stopStream() { if (ES) { ES.close(); ES = null; } clearInterval(wallT); wallT = 0; }
async function loadLive() { if (!can('monitor') || S.me.role === 'super') return; try { const r = await api('GET', '/api/live'); const old = S.live; S.live = new Map(r.live.map(x => [x.id, { ...(old.get(x.id) || {}), ...x, frame: x.frame || (old.get(x.id) || {}).frame }])); } catch { } }
function bellUpdate() { const b = $('#bellN'); document.querySelectorAll('#bellN').forEach(x => { x.hidden = !S.unseen; x.textContent = S.unseen > 99 ? '99+' : S.unseen; }); }
async function startStream() {
  if (ES || !isStaff()) return;
  await loadLive();
  if (isAdmin() || S.me.role === 'super') { try { const r = await api('GET', '/api/alerts'); S.alerts = r.alerts; S.unseen = r.unseen; bellUpdate(); } catch { } }
  ES = new EventSource('/api/stream');
  ES.addEventListener('alert', e => { const a = JSON.parse(e.data); S.alerts.unshift(a); S.unseen++; bellUpdate(); toast((a.kind === 'download' ? '⚠ ' : '') + a.text, a.sev === 'high' ? 'bad' : 'warn'); });
  ES.addEventListener('hand', e => { const d = JSON.parse(e.data); S.feed.unshift({ t: d.t, type: 'info', label: 'Hand raised', name: d.name, detail: d.text || d.exam }); const o = S.live.get(d.id); if (o) o.hand = { t: d.t, text: d.text }; toast('✋ ' + d.name + ' is asking for help' + (d.text ? ': ' + d.text : ''), 'warn'); });
  ES.addEventListener('scan', e => { const d = JSON.parse(e.data); S.scans = null; S.feed.unshift({ t: d.t, type: 'info', label: 'Room scan received', name: d.name, detail: d.n + ' frames' }); toast('Room scan received from ' + d.name); if (S.view === 'monitor' && S.monTab === 'scans' && !S.mode) render(); });
  const up = d => { const o = S.live.get(d.id) || {}; S.live.set(d.id, { ...o, ...d, frame: d.frame || o.frame }); };
  ES.addEventListener('hb', e => up(JSON.parse(e.data)));
  ES.addEventListener('live', e => up(JSON.parse(e.data)));
  ES.addEventListener('viol', e => { const d = JSON.parse(e.data); S.feed.unshift(d); S.feed.length = Math.min(S.feed.length, 80); const o = S.live.get(d.id); if (o) { o.integrity = d.integrity ?? o.integrity; o.last = d.label + (d.detail ? ' — ' + d.detail : ''); o.alert = vw(d.type) >= 6; if (d.type === 'tab') o.tabs = (o.tabs || 0) + 1; } });
  ES.addEventListener('done', e => { const d = JSON.parse(e.data); S.live.delete(d.id); S.feed.unshift({ t: now(), type: 'info', label: 'Finished: ' + d.status, name: '', detail: d.reason || '' }); });
  ES.onerror = () => { };
  wallT = setInterval(() => { drawWall(); drawSpot(); }, 1000);
  setInterval(() => { if (S.view === 'monitor' && !S.mode && !document.hidden) loadLive(); }, 15000);
}
function tile(c) {
  const [, rc] = risk(c.integrity); const left = Math.max(0, (c.deadline - now() - S.skew) / 1000); const lobby = c.status === 'lobby';
  return `<div class="tile ${c.integrity < 60 || c.alert || lobby ? 'hot' : ''}"><div class="feed">${lobby && c.checkinSnap ? `<div class="idpair" style="width:100%;height:100%"><img src="/api/snaps/${encodeURIComponent(c.checkinSnap)}" alt="Check-in photo">${c.frame ? `<img src="${esc(c.frame)}" alt="Live camera">` : '<span>Waiting…</span>'}</div>` : c.frame ? `<img src="${esc(c.frame)}" alt="Camera feed of ${esc(c.name)}">` : `<span>${c.cam === false ? 'No camera' : 'Waiting for video…'}</span>`}<span class="tag chip ${c.online ? 'live' : 'warn'}"><span class="dot"></span>${lobby ? 'LOBBY' : c.online ? 'LIVE' : 'NO SIGNAL'}</span><span class="tag2 chip ${rc}">${c.integrity}</span></div>
  <div class="bd"><div class="row" style="gap:6px"><b>${esc(c.name)}</b><span class="sp"></span><span class="sm nw">${c.status === 'in-progress' ? clock(left) : esc(c.status)}</span></div><div class="sm mut">${esc(c.exam)} · ${esc(c.username || '')}${c.ready != null ? ` · <b class="${c.ready >= 80 ? 'pill-ok' : 'pill-bad'}">ready ${c.ready}%</b>` : ''}</div>
  <div class="meter"><i style="width:${c.integrity}%;background:${c.integrity >= 80 ? 'var(--ok)' : c.integrity >= 60 ? 'var(--warn)' : 'var(--pink)'}"></i></div>
  <div class="row sm" style="gap:6px"><span class="chip">${c.answered}/${c.total} answered</span><span class="chip ${c.tabs > c.maxTabs ? 'bad' : c.tabs ? 'warn' : ''}">Tabs ${c.tabs}/${c.maxTabs}</span></div>
  <div class="sm ${c.alert ? '' : 'mut'}" style="${c.alert ? 'color:var(--pink);font-weight:600' : ''}">${esc(c.last || 'No issues so far')}</div>
  ${c.hand ? `<div class="handnote">✋ Asking for help${c.hand.text ? ': ' + esc(c.hand.text) : ''}</div>` : ''}${c.scanPending ? '<div class="sm" style="color:var(--warn);font-weight:600">Room scan requested — waiting</div>' : ''}
  <div class="acts">${can('watch') ? `<button class="btn sm pri" data-act="watch" data-id="${c.id}">${icon('eye')}Watch</button>` : ''}${lobby ? `${can('admit') ? `<button class="btn sm pri" data-act="padmit" data-id="${c.id}">Admit</button><button class="btn sm alarm" data-act="preject" data-id="${c.id}">Refuse</button>` : ''}` : `${can('message') ? `<button class="btn sm" data-act="pmsg" data-id="${c.id}">Message</button>` : ''}${can('extend') ? `<button class="btn sm" data-act="pext" data-id="${c.id}">+5 min</button>` : ''}`}${can('roomscan') ? `<button class="btn sm" data-act="pscan" data-id="${c.id}" ${c.scanPending ? 'disabled' : ''}>${icon('scan')}Scan room</button>` : ''}${!lobby && can('terminate') ? `<button class="btn sm alarm" data-act="pterm" data-id="${c.id}">End exam</button>` : ''}</div></div></div>`;
}
function wallHtml() { const l = [...S.live.values()].sort((a, b) => (b.status === 'lobby') - (a.status === 'lobby') || a.integrity - b.integrity); return l.length ? `<div class="wall">${l.map(tile).join('')}</div>` : `<div class="card"><h3>No one is sitting an exam right now</h3><p class="mut">Candidates appear here the moment they check in. Those waiting in a lobby appear first, with their check-in photo beside the live camera.</p></div>`; }
const feedHtml = () => S.feed.length ? S.feed.slice(0, 40).map(f => `<div class="al"><span class="chip ${vw(f.type) >= 8 ? 'bad' : 'warn'}">${esc(f.label || vl(f.type))}</span><span>${esc(f.name || '')}</span><span class="t">${fmtT(f.t)}</span><span class="sm mut">${esc(f.detail || '')}</span></div>`).join('') : '<p class="mut">Alerts stream here the moment they happen.</p>';
function drawWall() { if (S.view !== 'monitor' || S.mode) return; const w = $('#wall'); if (w) w.innerHTML = wallHtml(); const f = $('#feed'); if (f) f.innerHTML = feedHtml(); }
function vMonitor() {
  after.push(loadLive);
  const hands = [...S.live.values()].filter(c => c.hand).length;
  const tabs = `<div class="tabs">${[['wall', 'Live wall'], ['scans', 'Room scans'], ['alerts', 'Alerts' + (hands ? ' · ✋' + hands : '')]].filter(t => t[0] !== 'scans' || can('evidence')).map(([k, t]) => `<button class="${S.monTab === k ? 'on' : ''}" data-act="montab" data-v="${k}">${t}</button>`).join('')}</div>`;
  const top = head('Live monitor', 'Watch each candidate’s camera and screen, ask for a room scan, and step in when something looks wrong.', can('message') ? `<button class="btn" data-act="broadcast">Message everyone</button>` : '');
  if (S.monTab === 'scans') { after.push(loadScans); return top + tabs + `<div id="scans">${scansHtml()}</div>`; }
  if (S.monTab === 'alerts') return top + tabs + `<div class="card"><div class="alerts" id="feed" style="max-height:none">${feedHtml()}</div></div>`;
  return top + tabs + `<div class="mongrid"><div id="wall">${wallHtml()}</div><div class="card feedcard"><h3>Alert stream</h3><div class="alerts" id="feed">${feedHtml()}</div></div></div>`;
}
/* ---- spotlight: one candidate's live window ---- */
function spotHtml() {
  const c = S.live.get(S.spot) || {}; const ex = byE(c.examId) || { questions: [] }; const ui = c.ui || {}; const q = ex.questions.find(x => x.id === ui.qid);
  let ans = '<i class="mut">no answer yet</i>'; if (q && ui.ans != null && ui.ans !== '') ans = q.type === 'mcq' ? esc(q.options[+ui.ans] || '') + (+ui.ans === q.answer ? ' <span class="chip ok">correct</span>' : ' <span class="chip bad">wrong</span>') : `<span style="white-space:pre-wrap">${esc(String(ui.ans).slice(0, 600))}</span>`;
  return `<div class="spot"><figure><figcaption>Camera</figcaption>${c.frame ? `<img src="${esc(c.frame)}" alt="Camera">` : '<div class="feed">Waiting for video…</div>'}</figure><figure><figcaption>Screen</figcaption>${c.screen ? `<img src="${esc(c.screen)}" alt="Screen">` : `<div class="feed">${c.screenOn ? 'Waiting for screen…' : 'Screen sharing is not required for this exam'}</div>`}</figure></div>
  <div class="mirror"><div class="row"><span class="chip">On question ${ui.q != null ? ui.q + 1 : '—'} of ${c.total || '—'}</span><span class="chip ${ui.focus === false ? 'bad' : 'ok'}">${ui.focus === false ? 'Away from the exam' : 'In the exam window'}</span><span class="chip ${ui.fs ? 'ok' : 'warn'}">${ui.fs ? 'Full screen' : 'Not full screen'}</span>${ui.scanning ? '<span class="chip live">Scanning room</span>' : ''}<span class="chip ${risk(c.integrity || 100)[1]}">Integrity ${c.integrity ?? '—'}</span><span class="chip">${c.answered ?? 0}/${c.total ?? 0} answered</span></div>
  ${q ? `<p class="qmirror">${esc(q.text)}</p><p class="sm">Their answer: ${ans}</p>` : '<p class="mut sm">Their current question appears here.</p>'}<p class="sm ${c.alert ? 'pill-bad' : 'mut'}">${esc(c.last || 'No issues so far')}</p></div>`;
}
function drawSpot() { if (!S.spot) return; const el = $('#spotBody'); if (el) el.innerHTML = spotHtml(); else S.spot = null; }

/* ---------------- room scans ---------------- */
async function loadScans() { try { S.scans = await api('GET', '/api/scans'); const el = $('#scans'); if (el) el.innerHTML = scansHtml(); startPlayers(); } catch (e) { toast(e.message, 'bad'); } }
function scansHtml() {
  if (!S.scans) return '<p class="mut">Loading room scans…</p>';
  const p = S.scans.pending.filter(x => !x.failed);
  return `${p.length ? `<div class="card"><h3>Waiting for</h3>${p.map(x => `<p>${esc(x.name)} <span class="mut sm">— asked by ${esc(x.by)} ${rel(x.t)}</span></p>`).join('')}</div>` : ''}
  ${S.scans.scans.length ? `<div class="scangrid">${S.scans.scans.map(s => `<div class="card scancard"><div class="player" data-frames="${esc(s.frames.join(','))}"><img alt="Room scan of ${esc(s.name)}" src="/api/snaps/${encodeURIComponent(s.frames[0] || '')}"><span class="chip live pf">1 / ${s.frames.length}</span></div><div class="row" style="margin-top:10px"><div><b>${esc(s.name)}</b><div class="sm mut">${esc(s.exam)} · ${esc(s.kind)} · ${fmtD(s.t)}</div></div><span class="sp"></span><button class="btn sm" data-act="playtoggle">Pause</button></div></div>`).join('')}</div>` : '<div class="card"><h3>No room scans yet</h3><p class="mut">Press <b>Scan room</b> on a candidate in the live wall. They get a guided 30-second scan: desk, walls, behind them, under the desk, ears and hands. The time it takes is added back to their clock.</p></div>'}`;
}
let playT = 0;
function startPlayers() { clearInterval(playT); playT = setInterval(() => { document.querySelectorAll('.player').forEach(pl => { if (pl.dataset.paused) return; const f = pl.dataset.frames.split(',').filter(Boolean); if (!f.length) return; const i = ((+pl.dataset.i || 0) + 1) % f.length; pl.dataset.i = i; pl.querySelector('img').src = '/api/snaps/' + encodeURIComponent(f[i]); pl.querySelector('.pf').textContent = (i + 1) + ' / ' + f.length; }); if (!document.querySelector('.player')) clearInterval(playT); }, 650); }

/* ---------------- access control (admin) ---------------- */
function vAccess() {
  after.push(async () => { try { S.permData = await api('GET', '/api/perms'); S.permEdit = { defaults: { ...S.permData.defaults }, users: Object.fromEntries(S.permData.examiners.map(e => [e.id, { ...e.overrides }])) }; const el = $('#permBox'); if (el) el.innerHTML = permHtml(); } catch (e) { toast(e.message, 'bad'); } });
  return head('Access control', 'You decide what examiners may do. Admins always have every permission. Everything here is enforced by the server, and every attempt to go beyond it is reported to you.', `<button class="btn pri" data-act="savePerms">Save changes</button>`) + `<div id="permBox"><p class="mut">Loading…</p></div>`;
}
function permHtml() {
  const d = S.permData, E2 = S.permEdit; const eff = (uid, k) => uid in E2.users && k in E2.users[uid] ? E2.users[uid][k] : E2.defaults[k];
  return `<p class="sm mut permhint">Swipe the table sideways to see each examiner.</p><div class="card scroll"><table class="perm"><thead><tr><th>Permission</th><th class="c">All examiners<br><span class="sm mut">default</span></th>${d.examiners.map(e => `<th class="c">${esc(e.name)}<br><span class="sm mut">${esc(e.username)}</span></th>`).join('')}</tr></thead><tbody>${Object.entries(d.defs).map(([k, l]) => `<tr><td>${esc(l)}${k === 'download' ? ' <span class="chip warn">admin alerted on every blocked try</span>' : ''}</td><td class="c"><input type="checkbox" data-pd="${k}" ${E2.defaults[k] ? 'checked' : ''} aria-label="Default: ${esc(l)}"></td>${d.examiners.map(e => { const own = e.id in E2.users && k in E2.users[e.id]; return `<td class="c ${own ? 'custom' : ''}"><input type="checkbox" data-pu="${e.id}" data-pk="${k}" ${eff(e.id, k) ? 'checked' : ''} aria-label="${esc(e.name)}: ${esc(l)}">${own ? `<button class="linkbtn" data-act="permReset" data-u="${e.id}" data-k="${k}" title="Use the default">reset</button>` : ''}</td>`; }).join('')}</tr>`).join('')}</tbody></table></div>
  <p class="sm mut">Highlighted cells are personal exceptions to the default. Saving asks for your authenticator code. Students never get staff permissions; they only see their own exams and results.</p>`;
}

/* ---------------- analytics ---------------- */
function dataset() { const f = S.af; let ex = D.exams; if (f.subject) ex = ex.filter(e => e.subject === f.subject); if (f.year) ex = ex.filter(e => String(e.year) === f.year); if (f.sem) ex = ex.filter(e => String(e.sem) === f.sem); if (f.exam) ex = ex.filter(e => e.id === f.exam); const ids = new Set(ex.map(e => e.id)); return { ex, at: finished().filter(a => ids.has(a.examId)) }; }
function pearson(xs, ys) { const n = xs.length; if (n < 3) return 0; const mx = avg(xs), my = avg(ys); let a = 0, b = 0, c = 0; for (let i = 0; i < n; i++) { a += (xs[i] - mx) * (ys[i] - my); b += (xs[i] - mx) ** 2; c += (ys[i] - my) ** 2; } return b && c ? a / Math.sqrt(b * c) : 0; }
function vAnalytics() { return vAnalytics0() + obeCard(dataset().at); }
function vAnalytics0() {
  const { at } = dataset(); const f = S.af; const passOf = a => a.pct >= ((byE(a.examId) || {}).passPct || 40);
  const subjects = [...new Set(D.exams.map(e => e.subject))].sort();
  const sel = (k, l, opts) => `<label class="f">${l}<select data-af="${k}"><option value="">All</option>${opts.map(([v, t]) => `<option value="${esc(v)}" ${String(f[k] || '') === String(v) ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select></label>`;
  const bySub = Object.entries(groupBy(at, a => byE(a.examId).subject)).map(([k, v]) => ({ l: k, v: avg(v.map(a => a.pct)), t: r1(avg(v.map(a => a.pct))) + '%' })).sort((a, b) => b.v - a.v);
  const years = [...new Set(D.exams.map(e => e.year))].sort(), sems = [...new Set(D.exams.map(e => e.sem))].sort((a, b) => a - b);
  const byYear = years.map(y => { const v = at.filter(a => byE(a.examId).year === y); return { l: 'Year ' + y, v: avg(v.map(a => a.pct)), t: v.length ? r1(avg(v.map(a => a.pct))) + '%' : '—', n: v.length }; });
  const bySem = sems.map(s => { const v = at.filter(a => byE(a.examId).sem === s); return { l: 'S' + s, v: avg(v.map(a => a.pct)), t: v.length ? Math.round(avg(v.map(a => a.pct))) : '—' }; });
  const hist = Array.from({ length: 10 }, (_, i) => ({ l: i * 10 + '', v: at.filter(a => Math.min(9, Math.floor(a.pct / 10)) === i).length, hl: i < 4 }));
  const vcount = Object.entries(groupBy(at.flatMap(a => a.violations || []).filter(v => v.type !== 'info'), v => v.type)).map(([k, v]) => ({ l: vl(k), v: v.length, t: v.length })).sort((a, b) => b.v - a.v); const vmax = Math.max(1, ...vcount.map(v => v.v)); vcount.forEach(v => v.max = vmax);
  const stu = Object.entries(groupBy(at, a => a.studentId)).map(([k, v]) => ({ u: byU(k), p: avg(v.map(a => a.pct)), i: avg(v.map(a => a.integrity)), n: v.length })).filter(x => x.u);
  const top = stu.slice().sort((a, b) => b.p - a.p).slice(0, 8); const atRisk = stu.filter(s => s.p < 45).sort((a, b) => a.p - b.p).slice(0, 8);
  const r = pearson(at.map(a => a.integrity), at.map(a => a.pct)); const pr = at.length ? at.filter(passOf).length / at.length * 100 : 0;
  const ins = [];
  if (bySub.length > 1) ins.push(`<b>${esc(bySub[bySub.length - 1].l)}</b> is the hardest paper in this view at ${bySub[bySub.length - 1].t} average; <b>${esc(bySub[0].l)}</b> is the strongest at ${bySub[0].t}.`);
  if (vcount.length) ins.push(`The most common integrity event is <b>${esc(vcount[0].l.toLowerCase())}</b> (${vcount[0].v} times).`);
  if (at.length > 8) ins.push(Math.abs(r) < .15 ? 'Integrity score and marks are barely related here — flagged candidates are not scoring unusually high.' : r > 0 ? `Candidates with cleaner sessions score higher (correlation ${r1(r)}).` : `Lower-integrity sessions score <b>higher</b> (correlation ${r1(r)}) — review those attempts closely.`);
  if (atRisk.length) ins.push(`${atRisk.length} student${atRisk.length > 1 ? 's' : ''} average below 45% — listed under “Needs support”.`);
  let qd = ''; if (f.exam) { const e = byE(f.exam); qd = `<div class="card"><h3>Question difficulty — ${esc(e.title)}</h3>${barRows([...e.questions, ...[...new Map(at.flatMap(a => Object.values(a.qs || {})).map(q => [q.id, q])).values()]].map((q, i) => { const sat = at.filter(a => (a.order || []).includes(q.id)); const v = sat.map(a => Math.max(0, ((a.qmarks || {})[q.id] || 0) / (q.marks || 1) * 100)); return { l: 'Q' + (i + 1) + ' ' + q.text, v: avg(v), t: Math.round(avg(v)) + '% right' }; }), i => i.v < 40)}</div>`; }
  after.push(() => { drawTrend(at); drawScatter(at); });
  const qs = new URLSearchParams(Object.entries(f).filter(([, v]) => v)).toString();
  return head('Analytics', 'Results and integrity by subject, year and semester — filter once, every chart follows.', `<button class="btn" data-act="dl" data-url="/api/export.csv${qs ? '?' + esc(qs) : ''}" data-name="proctorx-results.csv">${can('download') ? 'Download CSV' : '🔒 Download CSV'}</button>`) +
    `<div class="card grid g4" style="gap:12px">${sel('subject', 'Subject', subjects.map(s => [s, s]))}${sel('year', 'Year', years.map(y => [y, 'Year ' + y]))}${sel('sem', 'Semester', sems.map(s => [s, 'Semester ' + s]))}${sel('exam', 'Exam', D.exams.filter(e => exStatus(e) !== 'upcoming').map(e => [e.id, e.title]))}</div>
  <div class="grid g4">${kpi('Attempts', at.length)}${kpi('Average score', r1(avg(at.map(a => a.pct))) + '%')}${kpi('Pass rate', Math.round(pr) + '%')}${kpi('Average integrity', r1(avg(at.map(a => a.integrity))))}${kpi('High-risk sessions', at.filter(a => a.integrity < 60).length, 'bad')}</div>
  ${ins.length ? `<div class="card"><h3>What stands out</h3>${ins.map(i => `<p class="insight">${i}</p>`).join('')}</div>` : ''}
  <div class="grid g2"><div class="card"><h3>Average score by subject</h3>${barRows(bySub, i => i.v < 50)}<p class="sm mut" style="margin-top:10px">Pink bars average under 50%.</p></div><div class="card"><h3>Score distribution</h3>${colChart(hist)}<p class="sm mut">Students per 10-point band. Pink bands are below 40%.</p></div></div>
  <div class="grid g2"><div class="card"><h3>Year-wise average</h3>${colChart(byYear)}<p class="sm mut">${byYear.map(y => y.l + ': ' + y.n + ' attempts').join(' · ')}</p></div><div class="card"><h3>Semester-wise average</h3>${colChart(bySem)}</div></div>
  <div class="grid g2"><div class="card"><h3>Monthly trend</h3><div class="fig"><svg id="trend"></svg></div></div><div class="card"><h3>Integrity vs score</h3><div class="fig"><svg id="scatter"></svg></div><p class="sm mut">Each dot is one attempt. Top-left dots — high marks, low integrity — deserve a second look.</p></div></div>
  ${qd}
  <div class="grid g2"><div class="card"><h3>Integrity events</h3>${barRows(vcount, () => true)}</div><div class="card"><h3>Top performers</h3>${stuTable(top)}<h3 style="margin-top:16px">Needs support</h3>${atRisk.length ? stuTable(atRisk) : '<p class="mut">No student averages below 45% here.</p>'}</div></div>`;
}
const stuTable = l => `<table><thead><tr><th>Student</th><th class="r">Exams</th><th class="r">Avg</th><th class="r">Integrity</th></tr></thead><tbody>${l.map(s => `<tr><td>${esc(s.u.name)}<div class="sm mut">Year ${esc(s.u.year)}</div></td><td class="r">${s.n}</td><td class="r"><b>${r1(s.p)}%</b></td><td class="r">${Math.round(s.i)}</td></tr>`).join('')}</tbody></table>`;
function obs(svg, draw) { if (!svg) return; const ro = new ResizeObserver(() => draw()); ro.observe(svg.parentElement); ROs.push(ro); }
function drawTrend(at) { const s = $('#trend'); obs(s, () => { const W = s.clientWidth, H = s.clientHeight; if (!W) return; const g = groupBy(at, a => { const d = new Date(a.submittedAt || a.startedAt); return d.getFullYear() * 100 + d.getMonth(); }); const ks = Object.keys(g).sort(); if (!ks.length) { s.innerHTML = ''; return; } const pts = ks.map(k => ({ k: +k, v: avg(g[k].map(a => a.pct)) })); const L = 36, R = 14, T = 24, B = 30; const x = i => L + (pts.length < 2 ? (W - L - R) / 2 : i / (pts.length - 1) * (W - L - R)), y = v => T + (1 - v / 100) * (H - T - B); const mn = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']; s.innerHTML = [0, 25, 50, 75, 100].map(v => `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="var(--line)"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end" font-size="11" fill="var(--mut)">${v}</text>`).join('') + `<polyline fill="none" stroke="var(--ink)" stroke-width="2.5" points="${pts.map((p, i) => x(i) + ',' + y(p.v)).join(' ')}"/>` + pts.map((p, i) => `<circle cx="${x(i)}" cy="${y(p.v)}" r="4.5" fill="var(--pink)"/><text x="${x(i)}" y="${y(p.v) - 10}" text-anchor="middle" font-size="11.5" font-weight="700" fill="var(--ink)">${Math.round(p.v)}</text>${W > 420 || i % 2 === 0 ? `<text x="${x(i)}" y="${H - 10}" text-anchor="middle" font-size="11" fill="var(--mut)">${mn[p.k % 100]}</text>` : ''}`).join(''); }); }
function drawScatter(at) { const s = $('#scatter'); obs(s, () => { const W = s.clientWidth, H = s.clientHeight; if (!W) return; const L = 36, R = 12, T = 12, B = 30; const x = v => L + v / 100 * (W - L - R), y = v => T + (1 - v / 100) * (H - T - B); s.innerHTML = `<rect x="${L}" y="${T}" width="${x(60) - L}" height="${y(60) - T}" fill="var(--pinkbg)" opacity=".7"/>` + [0, 50, 100].map(v => `<line x1="${L}" x2="${W - R}" y1="${y(v)}" y2="${y(v)}" stroke="var(--line)"/><text x="${L - 6}" y="${y(v) + 4}" text-anchor="end" font-size="11" fill="var(--mut)">${v}</text><text x="${x(v)}" y="${H - 12}" text-anchor="middle" font-size="11" fill="var(--mut)">${v}</text>`).join('') + at.map(a => `<circle cx="${x(a.integrity)}" cy="${y(a.pct)}" r="3.6" fill="${a.integrity < 60 ? 'var(--pink)' : 'var(--ink)'}" opacity=".7"/>`).join('') + `<text x="${W - R}" y="${H - 1}" text-anchor="end" font-size="11" fill="var(--mut)">integrity →</text><text x="${L + 4}" y="${T + 12}" font-size="11" fill="var(--mut)">score ↑</text>`; }); }

/* ---------------- review + collusion ---------------- */
function vReview() {
  if (S.rf === 'collusion') return vCollusion();
  let l = finished(); if (S.rf === 'pending') l = l.filter(needsReview); else if (S.rf === 'flagged') l = l.filter(a => a.integrity < 60 || (a.review && a.review.verdict !== 'cleared')); l.sort((a, b) => a.integrity - b.integrity);
  return head('Review & grading', 'Check evidence, confirm written answers and give a verdict. Every verdict re-signs the result certificate.') + reviewTabs() +
    `<div class="card scroll"><table class="stack"><thead><tr><th>Student</th><th>Exam</th><th class="r">Score</th><th>Integrity</th><th>Verdict</th><th></th></tr></thead><tbody>${l.slice(0, 120).map(a => { const u = byU(a.studentId) || {}, e = byE(a.examId) || {}; const [rl, rc] = risk(a.integrity); return `<tr><td><b>${esc(u.name)}</b><div class="sm mut">${esc(u.username)}</div></td><td>${esc(e.title)}<div class="sm mut">${fmtD(a.startedAt)}</div></td><td class="r nw"><b>${a.pct}%</b><div class="sm mut">${a.score}/${a.max}</div></td><td><span class="chip ${rc}">${a.integrity} · ${rl}</span></td><td>${a.review ? `<span class="chip ${a.review.verdict === 'cleared' ? 'ok' : a.review.verdict === 'warning' ? 'warn' : 'bad'}">${esc(a.review.verdict)}</span>` : '<span class="chip warn">Pending</span>'}${a.status !== 'submitted' ? `<div class="sm mut">${esc(a.status)}</div>` : ''}</td><td class="r"><button class="btn sm pri" data-act="openAttempt" data-id="${a.id}">Review</button></td></tr>`; }).join('') || '<tr><td colspan="6" class="mut">Nothing waiting.</td></tr>'}</tbody></table></div>`;
}
const reviewTabs = () => `<div class="tabs">${[['pending', 'Needs review'], ['flagged', 'Flagged'], ['all', 'All attempts'], ['collusion', 'Collusion scan']].filter(t => t[0] !== 'collusion' || can('collusion')).map(([k, t]) => `<button class="${S.rf === k ? 'on' : ''}" data-act="rf" data-v="${k}">${t}</button>`).join('')}</div>`;
function vCollusion() {
  const ex = D.exams.filter(e => finished().some(a => a.examId === e.id));
  return head('Collusion scan', 'Compares every pair of candidates: identical wrong MCQ answers, copied wording in written answers and near-identical submit times.') + reviewTabs() +
    `<div class="card row"><label class="f" style="flex:1">Exam<select id="colEx">${ex.map(e => `<option value="${e.id}" ${S.colEx === e.id ? 'selected' : ''}>${esc(e.title)}</option>`).join('')}</select></label><button class="btn pri" data-act="runCol" style="align-self:end">Scan</button></div><div id="colOut">${S.colOut || '<p class="mut">Choose an exam and scan. Sharing the same wrong answers is far stronger evidence than sharing right ones.</p>'}</div>`;
}
function attemptDetail(r) {
  const a = r.attempt, e = r.exam, u = r.student; const [rl, rc] = risk(a.integrity); const off = t => clock((t - a.startedAt) / 1000);
  const v = (a.violations || []).filter(x => x.type !== 'info'); const g = groupBy(v, x => x.type);
  const summary = v.length ? 'Recorded ' + Object.entries(g).map(([k, x]) => x.length + '× ' + vl(k).toLowerCase()).join(', ') + '. First event ' + off(v[0].t) + ' into the exam.' : 'Clean session — no integrity events recorded.';
  const qs = (a.order || []).map(id => (a.qs && a.qs[id]) || e.questions.find(q => q.id === id)).filter(Boolean);
  return `<div class="row"><div><h2>${esc(u.name)}</h2><p class="mut">${esc(e.title)} · ${fmtD(a.startedAt)}${a.submittedAt ? ' · ' + Math.round((a.submittedAt - a.startedAt) / MIN) + ' min' : ''} · ${esc(r.ip || '')}</p></div><span class="sp"></span><button class="btn ghost sm" data-act="close">Close</button></div>
  <div class="grid g4">${kpi('Score', a.score + ' / ' + a.max)}${kpi('Percent', a.pct + '%')}${kpi('Integrity', a.integrity, a.integrity < 60 ? 'bad' : '')}${kpi('Tab switches', a.tabs + ' / ' + e.maxTabs, a.tabs > e.maxTabs ? 'bad' : '')}</div>
  <p class="insight"><span class="chip ${rc}">${rl}</span> ${esc(summary)}${a.status !== 'submitted' ? ' Ended as <b>' + esc(a.status) + '</b>' + (a.endReason ? ' — ' + esc(a.endReason) : '') + '.' : ''}</p>
  <div class="row">${a.cert ? `<p class="sm mut" style="margin:0">Certificate <span class="code">${esc(a.cert)}</span></p>` : ''}<span class="sp"></span><button class="btn sm" data-act="dl" data-url="/api/attempts/${encodeURIComponent(a.id)}/report.html" data-name="evidence-${esc(u.username)}.html">${can('download') ? 'Download evidence report' : '🔒 Evidence report'}</button></div>
  ${r.evidenceHidden ? '<p class="sm mut">Camera evidence is hidden: your admin has not given you the evidence permission.</p>' : ''}
  ${(r.scans || []).length ? `<h3>Room scans</h3><div class="scangrid">${r.scans.map(sc => `<div class="player" data-frames="${esc(sc.frames.join(','))}"><img alt="Room scan" src="/api/snaps/${encodeURIComponent(sc.frames[0] || '')}"><span class="chip live pf">1 / ${sc.frames.length}</span><span class="chip pk">${esc(sc.kind)} · ${off(sc.t)}</span></div>`).join('')}</div>` : ''}
  ${a.preflight ? `<h3>Readiness check before the exam</h3><div class="row" style="gap:6px"><span class="chip ${a.preflight.score >= 80 ? 'ok' : 'warn'}">Readiness ${a.preflight.score}%</span>${Object.entries(a.preflight.checks || {}).map(([k, v]) => `<span class="chip ${v === 'ok' ? 'ok' : v === 'bad' ? 'bad' : 'warn'}">${esc(k)}</span>`).join('')}${a.preflight.ms ? `<span class="chip">${a.preflight.ms} ms · ${a.preflight.kbps} KB/s</span>` : ''}${a.preflight.practice ? `<span class="chip">Practice ${a.preflight.practice.correct}/${a.preflight.practice.total}${a.preflight.practice.tabs ? ' · ' + a.preflight.practice.tabs + ' switch' : ''}</span>` : ''}</div><p class="sm mut" style="margin:0">${esc(a.preflight.device || '')}</p>` : ''}
  <h3>Event timeline</h3><div class="tl">${(a.violations || []).map(x => `<div><span class="nw"><b>${off(x.t)}</b></span><span>${esc(vl(x.type))}${x.detail ? ' — <span class="mut">' + esc(x.detail) + '</span>' : ''}</span><span class="chip ${vw(x.type) >= 8 ? 'bad' : vw(x.type) ? 'warn' : ''}">−${vw(x.type)}</span></div>`).join('') || '<p class="mut">No events.</p>'}</div>
  ${r.snaps && r.snaps.length ? `<h3>Camera evidence</h3><div class="gal">${r.snaps.map(s => `<figure><img src="/api/snaps/${encodeURIComponent(s.id)}" alt="Snapshot" loading="lazy"><figcaption>${s.why === 'Check-in photo' ? 'Check-in' : off(s.t)} · ${esc(s.why)}<br><span class="mut" title="SHA-256 of the stored image">#${esc(s.sha.slice(0, 10))}</span></figcaption></figure>`).join('')}</div>` : ''}
  <h3>Answers</h3>${a.codePending ? '<p class="insight"><i class="spin sm"></i> Programs are being compiled and tested…</p>' : ''}<form data-form="grade" data-id="${a.id}" class="grid" style="gap:10px">${qs.map((q, i) => reviewQ(q, i, a, e)).join('')}
  ${S.real ? '' : `<h3>Verdict</h3><div class="row">${[['cleared', 'Cleared'], ['warning', 'Warning issued'], ['malpractice', 'Malpractice — score void']].map(([k, t]) => `<label class="cb"><input type="radio" name="verdict" value="${k}" ${(a.review ? a.review.verdict : a.integrity < 60 ? 'warning' : 'cleared') === k ? 'checked' : ''}>${t}</label>`).join('')}</div><label class="f">Note to the record<textarea name="note" style="min-height:70px" maxlength="1000">${esc(a.review ? a.review.note : '')}</textarea></label><div class="row"><span class="sp"></span><button class="btn pri">Save review</button></div>`}</form>`;
}

function ansText(q, v) {
  if (v == null || v === '' || (Array.isArray(v) && !v.length)) return '<i class="mut">not answered</i>';
  if (q.type === 'mcq' || q.type === 'tf') return esc(q.options[+v]);
  if (q.type === 'msq') return v.map(x => esc(q.options[x])).join(', ');
  return esc(v) + (q.unit ? ' ' + esc(q.unit) : '');
}
function rightText(q) { return q.type === 'msq' ? q.answers.map(x => esc(q.options[x])).join(', ') : q.type === 'num' ? esc(q.answer) + (q.tol ? ' ± ' + esc(q.tol) : '') + (q.unit ? ' ' + esc(q.unit) : '') : q.type === 'fill' ? (q.accepted || []).map(esc).join(' / ') : esc(q.options[q.answer]); }
function reviewQ(q, i, a, e) {
  const v = a.answers[q.id]; const got = (a.qmarks || {})[q.id]; const t = a.times && a.times[q.id] ? ` · ${Math.round(a.times[q.id] / 1000)} s` : '';
  const head = `<div class="row" style="gap:6px"><b>Q${i + 1}.</b><span class="chip">${QT[q.type]}</span>${q.section ? `<span class="chip sec">${esc(q.section)}</span>` : ''}<span class="sp"></span><span class="chip ${got >= q.marks ? 'ok' : got > 0 ? 'warn' : 'bad'}">${got ?? 0} / ${q.marks}</span></div><b>${esc(q.text)}</b>`;
  const grade = S.real ? '' : (gv => `<label class="row sm">Marks awarded<input type="number" step="0.5" min="0" max="${q.marks}" name="g_${q.id}" value="${gv}" style="width:100px"> / ${q.marks}</label>`)(a.review && a.review.grades && a.review.grades[q.id] != null ? a.review.grades[q.id] : (a.auto || {})[q.id] || 0);
  if (OBJ.has(q.type)) return `<div class="qcard">${head}<div class="sm">Answer: ${ansText(q, v)}<span class="mut">${t}</span></div>${got >= q.marks ? '' : `<div class="sm mut">Correct: ${rightText(q)}</div>`}</div>`;
  if (q.type === 'short') { const m = (a.match || {})[q.id]; const thr = e.matchPct ?? 80;
    return `<div class="qcard">${head}<div style="white-space:pre-wrap">${v ? esc(v) : '<i class="mut">not answered</i>'}</div>${q.model ? `<div class="meterrow"><span class="sm">Match with model answer</span><div class="meter big"><i style="width:${m || 0}%;background:${(m || 0) >= thr ? 'var(--ok)' : 'var(--warn)'}"></i><em style="left:${thr}%"></em></div><b>${m ?? 0}%</b></div><div class="sm mut">Full marks at ${thr}% · ${(m || 0) >= thr ? 'threshold reached' : e.belowMatch === 'zero' ? 'below threshold: zero' : 'below threshold: proportional marks'}${t}</div><details><summary class="sm">Model answer</summary><p class="sm">${esc(q.model)}</p></details>` : `<div class="sm mut">Key-term pre-grade: ${(a.auto || {})[q.id] || 0} / ${q.marks} (terms: ${esc((q.keywords || []).join(', '))})</div>`}${grade}</div>`; }
  if (q.type === 'code') { const r = (a.codeRes || {})[q.id]; const thr = e.codePct ?? 80; const st = { ok: '✓', 'wrong-answer': 'wrong output', timeout: 'time limit', memory: 'memory limit', 'runtime-error': 'runtime error', 'output-limit': 'too much output' };
    return `<div class="qcard">${head}<pre class="codeview">${esc(v || '(no code)')}</pre>${a.codePending ? '<p class="sm mut">Evaluating…</p>' : r ? `<div class="meterrow"><span class="sm">Tests passed</span><div class="meter big"><i style="width:${r.pct}%;background:${r.pct >= thr ? 'var(--ok)' : 'var(--warn)'}"></i><em style="left:${thr}%"></em></div><b>${r.passed}/${r.total}</b></div>${r.compile ? `<pre class="out bad">${esc(r.compile)}</pre>` : ''}${r.error ? `<p class="sm pill-bad">${esc(r.error)}</p>` : ''}<div class="tgrid">${(r.details || []).map((x, j) => `<span class="tchip ${x.ok ? 'ok' : 'bad'}" title="${esc(x.status)}${x.hidden ? ' (hidden)' : ''}">${j + 1}${x.hidden ? '🔒' : ''} ${x.ok ? '✓' : esc(st[x.status] || x.status)}</span>`).join('')}</div><div class="sm mut">Full marks at ${thr}% tests passed${t}</div>` : ''}${S.real ? '' : `<div class="row">${grade}<span class="sp"></span><button type="button" class="btn sm" data-act="recode" data-id="${a.id}">Re-run programs</button></div>`}</div>`; }
  return '';
}
const OBJ = new Set(['mcq', 'tf', 'msq', 'num', 'fill']);
/* ---------------- audit + security ---------------- */
function vAudit() {
  after.push(async () => { try { const r = await api('GET', '/api/audit?limit=300'); const b = $('#audBody'); if (b) b.innerHTML = r.rows.map(l => `<tr><td class="nw">${fmtD(l.t)}</td><td><b>${esc(l.actor)}</b><div class="sm mut">${esc(l.role)} · ${esc(l.ip)}</div></td><td>${esc(l.action)}</td><td class="sm mut" title="${esc(l.hash)}">#${esc(String(l.seq))}</td></tr>`).join(''); } catch (e) { toast(e.message, 'bad'); } });
  return head('Audit log', 'Every sign-in, schedule change, account action, proctor command and verdict. Entries are chained with a keyed hash, so any edit to the database shows up.', `<button class="btn pri" data-act="verifyAudit">Verify the chain</button>`) + `<div id="audRes"></div><div class="card scroll"><table class="stack"><thead><tr><th>When</th><th>Who</th><th>Action</th><th>#</th></tr></thead><tbody id="audBody"><tr><td colspan="4" class="mut">Loading…</td></tr></tbody></table></div>`;
}
function vSecurity() {
  after.push(async () => { try { const r = await api('GET', '/api/sessions'); const b = $('#sessBody'); if (b) b.innerHTML = r.sessions.map(s => `<tr><td>${s.current ? '<b>This browser</b>' : 'Other browser'}</td><td>${esc(s.ip)}</td><td class="nw">${fmtD(s.created)}</td><td class="nw">${rel(s.last)}</td></tr>`).join(''); } catch { } });
  return head('Security', 'Your sign-in protection and active sessions.') + `<div class="grid g2"><div class="card grid" style="gap:12px"><h3>Two-factor sign-in</h3><p><span class="chip ok">On</span> Codes from your authenticator app are required at every sign-in and for sensitive actions. Each code works once.</p><p class="sm mut">Lost your phone? An admin can reset it; you will set it up again at your next sign-in.</p>
  <h3 style="margin-top:8px">Active sessions</h3><div class="scroll"><table><thead><tr><th>Session</th><th>Network</th><th>Started</th><th>Last seen</th></tr></thead><tbody id="sessBody"></tbody></table></div><div><button class="btn alarm" data-act="logoutAll">Sign out everywhere</button></div></div>
  <div class="card"><h3>Change password</h3><form data-form="pw" class="grid" style="gap:12px"><label class="f">Current password<input type="password" name="old" autocomplete="current-password" required></label><label class="f">New password<input type="password" name="nw" minlength="10" autocomplete="new-password" required></label><label class="f">New password again<input type="password" name="nw2" minlength="10" autocomplete="new-password" required></label><button class="btn pri">Update password</button><p class="sm mut">At least 10 characters with letters and a number. Other sessions are signed out when you change it.</p></form></div></div>`;
}

/* ---------------- student ---------------- */
function vHome() {
  const u = S.me; const mine = D.attempts; const done = new Set(mine.filter(a => FINAL.has(a.status) || a.status === 'rejected').map(a => a.examId));
  const live = D.exams.filter(e => (exStatus(e) === 'live' || mine.some(a => a.examId === e.id && a.status === 'in-progress')) && !done.has(e.id)); const up = D.exams.filter(e => exStatus(e) === 'upcoming').sort((a, b) => a.start - b.start); const fin = mine.filter(a => FINAL.has(a.status) && !a.pending).sort((a, b) => b.startedAt - a.startedAt);
  return head('Hi, ' + esc(u.name.split(' ')[0]), `Year ${u.year} · Semester ${u.sem}${u.extra ? ' · you have ' + u.extra + '% extra time' : ''}`) +
    (live.length ? live.map(e => { const ip = mine.find(a => a.examId === e.id && ['in-progress', 'lobby', 'ready'].includes(a.status)); return `<div class="card" style="border:2px solid var(--pink)"><div class="row"><span class="chip live"><span class="dot"></span>Open now</span><span class="mut sm">start by ${fmtT(e.start + e.window * MIN)}</span></div><h2 style="margin:10px 0 6px">${esc(e.title)}</h2><p class="mut">${e.qCount} questions · ${e.duration} minutes · pass mark ${e.passPct}%${e.negative ? ' · negative marking' : ''}</p>
   <div class="row" style="margin:12px 0"><span class="chip ${e.maxTabs ? 'warn' : 'bad'}">${e.maxTabs ? e.maxTabs + ' tab switch' + (e.maxTabs === 1 ? '' : 'es') + ' allowed' : 'No tab switching'}</span>${e.camera ? `<span class="chip">Camera on throughout · ${e.camWarnings} warning${e.camWarnings === 1 ? '' : 's'}</span>` : ''}${e.mic ? '<span class="chip">Microphone on</span>' : ''}${e.fullscreen ? '<span class="chip">Full screen</span>' : ''}${e.hasCode ? '<span class="chip">Access code needed</span>' : ''}${e.requireAdmit ? '<span class="chip">Proctor admits you</span>' : ''}</div><button class="btn alarm" data-act="startExam" data-id="${e.id}">${ip ? 'Resume exam' : 'Start system check'}</button></div>`; }).join('') : `<div class="card"><h3>No exam is open for you right now</h3><p class="mut">When an exam opens it appears here with a start button.</p></div>`) +
    `<div class="grid g2"><div class="card"><h3>Coming up</h3><div class="sched">${up.map(e => `<div class="it"><div class="tm">${fmtT(e.start)}<small>${fmtDay(e.start)}</small></div><div><b>${esc(e.title)}</b><div class="sm mut">${e.duration} min · ${e.maxTabs} tab switches</div></div><div class="chip" data-cd="${e.start}">${rel(e.start)}</div></div>`).join('') || '<p class="mut">Nothing scheduled.</p>'}</div></div>
  <div class="card"><h3>My progress</h3>${fin.length ? colChart(fin.slice(0, 8).reverse().map(a => ({ l: (byE(a.examId) || {}).code || '', v: a.pct, t: Math.round(a.pct) + '%', hl: a.pct < 40 }))) : '<p class="mut">Your scores will chart here.</p>'}</div></div>`;
}
function vResults() {
  const mine = D.attempts.filter(a => FINAL.has(a.status)).sort((a, b) => b.startedAt - a.startedAt);
  return head('Results', 'Marks, integrity, verdicts and a verifiable certificate code for every exam you sat.') + `<div class="card scroll"><table class="stack"><thead><tr><th>Exam</th><th>Date</th><th class="r">Score</th><th>Result</th><th>Integrity</th><th></th></tr></thead><tbody>${mine.map(a => { const e = byE(a.examId) || {}; return `<tr><td><b>${esc(e.title)}</b><div class="sm mut">Sem ${esc(e.sem)}</div></td><td class="nw">${fmtDay(a.startedAt)}</td><td class="r">${a.pending ? `<span class="mut">${/program/i.test(a.pendingWhy || '') ? 'evaluating…' : 'after review'}</span>` : `<b>${a.pct}%</b><div class="sm mut">${a.score}/${a.max}</div>`}</td><td>${a.pending ? `<span class="chip warn">${/program/i.test(a.pendingWhy || '') ? 'Evaluating programs' : 'Awaiting review'}</span>` : a.verdict === 'malpractice' ? '<span class="chip bad">Void</span>' : a.pct >= a.passPct ? '<span class="chip ok">Pass</span>' : '<span class="chip bad">Below pass</span>'}${a.status !== 'submitted' ? `<div class="sm mut">${esc(a.status)}</div>` : ''}</td><td><span class="chip ${risk(a.integrity)[1]}">${a.integrity}</span></td><td class="r"><button class="btn sm" data-act="openAttempt" data-id="${a.id}">Details</button></td></tr>`; }).join('') || '<tr><td colspan="6" class="mut">No results yet.</td></tr>'}</tbody></table></div>`;
}
function studentDetail(r) {
  const a = r.attempt, e = r.exam;
  return `<div class="row"><h2>${esc(e.title)}</h2><span class="sp"></span><button class="btn ghost sm" data-act="close">Close</button></div>${a.pending ? `<p class="insight">${esc(a.pendingWhy || 'Marks are released after the examiner reviews your attempt.')}</p>` : `<div class="grid g3">${kpi('Score', a.score + ' / ' + a.max)}${kpi('Percent', a.pct + '%')}${kpi('Integrity', a.integrity)}</div><p>Certificate code <span class="code">${esc(a.cert)}</span><br><span class="sm mut">Anyone can confirm this result at <b>${esc(location.origin)}/#verify</b>.</span></p>`}
  ${r.review ? `<h3>Answers</h3>${r.review.map((q, i) => `<div class="qcard"><div class="row"><b>Q${i + 1}.</b><span class="chip">${QT[q.type]}</span><span class="sp"></span><span class="chip ${q.awarded >= q.marks ? 'ok' : q.awarded > 0 ? 'warn' : 'bad'}">${q.awarded ?? 0} / ${q.marks}</span></div><b>${esc(q.text)}</b>${OBJ.has(q.type) ? `<div class="sm">Your answer: ${ansText(q, q.given)}</div>${q.awarded >= q.marks ? '' : `<div class="sm mut">Correct: ${rightText(q)}</div>`}` : q.type === 'code' ? `<pre class="codeview">${esc(q.given || '')}</pre>${q.tests ? `<div class="sm">Tests passed: <b>${q.tests.passed}/${q.tests.total}</b></div>` : ''}` : `<div style="white-space:pre-wrap">${esc(q.given || '')}</div>${q.match != null ? `<div class="sm mut">Match with model answer: ${q.match}%</div>` : ''}`}</div>`).join('')}` : `<p class="sm mut">${esc(r.answersNote || '')}</p>`}`;
}

/* ---------------- exam: check-in ---------------- */
const R = {};
function resetR() { clearTimeout(R.hbT); try { R.screen && R.screen.getTracks().forEach(t => t.stop()); } catch { } document.body.classList.remove('palopen'); try { R.stream && R.stream.getTracks().forEach(t => t.stop()); } catch { } try { R.ac && R.ac.close(); } catch { } (R.loops || []).forEach(clearInterval); for (const k of Object.keys(R)) delete R[k]; }
async function fingerprint() { const raw = [navigator.userAgent, screen.width + 'x' + screen.height + 'x' + screen.colorDepth, Intl.DateTimeFormat().resolvedOptions().timeZone, navigator.language, navigator.hardwareConcurrency, navigator.platform].join('|'); const h = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw)); return [...new Uint8Array(h)].slice(0, 16).map(b => b.toString(16).padStart(2, '0')).join(''); }
/* ---------------- pre-exam wizard: devices → practice → instructions → start ---------------- */
const CKI = { browser: 'M3 5h18v14H3zM3 9h18M7 7h.01', net: 'M2 9a15 15 0 0120 0M5 13a10 10 0 0114 0M8.5 16.5a5 5 0 017 0M12 20h.01', cam: 'M3 7h4l2-3h6l2 3h4v12H3zM12 17a4 4 0 100-8 4 4 0 000 8z', face: 'M12 12a4 4 0 100-8 4 4 0 000 8zM4 21c1-4 4-6 8-6s7 2 8 6', mic: 'M12 3a3 3 0 00-3 3v6a3 3 0 006 0V6a3 3 0 00-3-3zM5 11a7 7 0 0014 0M12 18v3', spk: 'M4 9h4l5-4v14l-5-4H4zM17 9a4 4 0 010 6M19.5 6.5a8 8 0 010 11', display: 'M3 4h18v12H3zM8 20h8M12 16v4', fs: 'M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5', screen: 'M3 4h18v12H3zM8 20h8M9 10l3-3 3 3M12 7v6', power: 'M3 8h15v8H3zM18 11h3v2h-3M6 11h6v2H6z', practice: 'M9 11l3 3 8-8M20 12v7a2 2 0 01-2 2H6a2 2 0 01-2-2V5a2 2 0 012-2h9', lock: 'M5 11h14v10H5zM8 11V7a4 4 0 018 0v4', clock: 'M12 7v5l3 2M12 2a10 10 0 100 20 10 10 0 000-20z', scan: 'M3 7V3h4M17 3h4v4M21 17v4h-4M7 21H3v-4M3 12h18', tab: 'M3 5h18v14H3zM3 9h7V5' };
const ckIcon = k => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${CKI[k] || CKI.browser}"/></svg>`;
function ckList(e) { return [['browser', 'Browser', 'Supports camera, full screen and secure sign-in', true], ['net', 'Connection', 'Speed and delay to the exam server', true], ['cam', 'Camera', 'Allowed and sending a picture', !!e.camera], ['face', 'Face and light', 'Your face is centred in the oval and well lit', false], ['mic', 'Microphone', 'We can hear your voice', !!e.mic], ['spk', 'Speakers', 'You can hear alert sounds', true], ['display', 'Single display', 'No second monitor attached', true], ['fs', 'Full screen', 'The exam can lock to full screen', false], ...(e.screen ? [['screen', 'Entire screen', 'Shared with your proctor', true]] : []), ['power', 'Power', 'Charged or plugged in', false]]; }
function readiness(e) { let w = 0, g = 0; for (const [k, , , req] of ckList(e)) { const W = req ? 2 : 1; w += W; const s = (R.ck || {})[k]; g += s === 'ok' ? W : s === 'warn' ? W / 2 : 0; } return Math.round(g / w * 100); }
const devicesReady = e => ckList(e).every(([k, , , req]) => !req || (R.ck || {})[k] === 'ok');
function attachCams() { document.querySelectorAll('video.livecam').forEach(v => { if (R.stream && v.srcObject !== R.stream) { v.srcObject = R.stream; v.play().catch(() => { }); } }); }
function browserName() { const u = navigator.userAgent; const m = u.match(/(Edg|OPR|Chrome|Firefox|Version)\/(\d+)/); const n = m ? { Edg: 'Edge', OPR: 'Opera', Chrome: 'Chrome', Firefox: 'Firefox', Version: 'Safari' }[m[1]] + ' ' + m[2] : 'Your browser'; return n + (/Android/.test(u) ? ' on Android' : /iPhone|iPad/.test(u) ? ' on iOS' : /Mac OS/.test(u) ? ' on Mac' : /Windows/.test(u) ? ' on Windows' : ''); }
function permHelp(err) { const n = err && err.name; return n === 'NotAllowedError' ? 'Blocked. Click the camera icon in the address bar, choose Allow, then try again.' : n === 'NotFoundError' ? 'No camera found. Plug one in and try again.' : n === 'NotReadableError' ? 'Another app is using the camera. Close Zoom, Teams or similar and try again.' : 'Camera not available on this device.'; }
function vCheck() {
  const e = byE(R.examId); R.step = R.step || 'devices'; after.push(attachCams); after.push(() => { const on = document.querySelector('.stepper li.on'); if (on && on.scrollIntoView) on.scrollIntoView({ block: 'nearest', inline: 'center' }); });
  const steps = [['devices', 'Devices'], ['practice', 'Practice'], ['rules', 'Instructions'], ['start', 'Start']]; const si = steps.findIndex(x => x[0] === R.step);
  const stepper = `<ol class="stepper" aria-label="Progress">${steps.map(([k, l], i) => `<li class="${i < si ? 'done' : i === si ? 'on' : ''}" ${i === si ? 'aria-current="step"' : ''}><span>${i < si ? '✓' : i + 1}</span>${l}</li>`).join('')}</ol>`;
  const body = R.step === 'devices' ? stepDevices(e) : R.step === 'practice' ? stepPractice(e) : stepRules(e);
  return `<div class="pre wiz"><div class="row">${logo(32)}<b class="disp" style="font-size:20px">${esc(S.cfg.org)}</b><span class="sp"></span><button class="btn ghost" data-act="leaveCheck">Exit</button></div>
  <div class="wizhead"><div><p class="sm" style="margin:0;opacity:.75">Getting ready for</p><h1>${esc(e.title)}</h1><p class="sm" style="margin:6px 0 0;opacity:.8">${e.qCount} questions · ${e.duration} minutes · opens until ${fmtT(e.start + e.window * MIN)}</p></div>${stepper}</div>${body}</div>`;
}
function ckAction(k, e) {
  const ck = R.ck || {};
  if (k === 'spk' && R.spk === 'ask') return `<div class="beeps"><span class="sm">How many beeps did you hear?</span>${[1, 2, 3, 4, 5].map(n => `<button class="btn sm" data-act="beepAns" data-n="${n}">${n}</button>`).join('')}<button class="btn sm ghost" data-act="spkTest">Play again</button></div>`;
  if (R.running) return '';
  if (k === 'spk' && R.checked && ck.spk !== 'ok') return `<div><button class="btn sm" data-act="spkTest">Play test sound</button></div>`;
  if (k === 'mic' && R.checked && ck.mic !== 'ok' && R.stream && R.stream.getAudioTracks().length) return `<div><button class="btn sm" data-act="micTest">Test my voice</button></div>`;
  if (k === 'screen' && ck.screen !== 'ok') return `<div><button class="btn sm alarm" data-act="shareScreen">Share entire screen</button></div>`;
  if ((k === 'cam' || k === 'display' || k === 'net') && R.checked && ck[k] === 'bad') return `<div><button class="btn sm" data-act="runCheck">Try again</button></div>`;
  if (k === 'face' && R.checked && R.stream && ck.face !== 'ok') return `<div><button class="btn sm" data-act="recal">Check my face again</button></div>`;
  return '';
}
function stepDevices(e) {
  const sc = readiness(e), ready = devicesReady(e), C = 2 * Math.PI * 52, ck = R.ck || {};
  const item = ([k, t, d, req]) => { const st = ck[k]; return `<div class="ckcard ${st || ''}"><span class="ckic">${ckIcon(k)}</span><div class="cktx"><b>${t}${req ? '' : ' <span class="optl">recommended</span>'}</b><span>${esc((R.ckm || {})[k] || d)}</span>${ckAction(k, e)}</div><span class="ckst" aria-label="${st || 'not checked'}">${st === 'ok' ? '✓' : st === 'bad' ? '✕' : st === 'warn' ? '!' : st === 'run' ? '<i class="spin sm"></i>' : ''}</span></div>`; };
  return `<div class="devgrid"><div class="card devcam"><div class="cam big"><video class="livecam" autoplay muted playsinline></video>${R.stream ? '' : `<div class="camph">${ckIcon('cam')}<p>Your camera preview appears here</p></div>`}<svg class="faceguide ${ck.face === 'ok' ? 'ok' : ''}" viewBox="0 0 100 75" preserveAspectRatio="none" aria-hidden="true"><ellipse cx="50" cy="37" rx="16" ry="24"/></svg></div>
   <div class="lvlrow" title="Microphone level">${ckIcon('mic')}<div class="lvl"><i id="pmic"></i></div></div>
   <div class="ready"><svg viewBox="0 0 120 120" aria-hidden="true"><circle cx="60" cy="60" r="52" class="rbg"/><circle cx="60" cy="60" r="52" class="rfg ${ready ? 'ok' : ''}" stroke-dasharray="${C}" stroke-dashoffset="${C * (1 - sc / 100)}"/></svg><div><b>${sc}%</b><span>${ready ? 'Ready for the practice round' : R.checked ? 'Fix the items marked ✕ to continue' : 'System readiness'}</span></div></div>
   <button class="btn pri big" data-act="runCheck" ${R.running ? 'disabled' : ''}>${R.running ? 'Checking…' : R.checked ? 'Run all checks again' : 'Start system check'}</button>
   <p class="sm mut" style="margin:0">We ask for camera${e.mic ? ' and microphone' : ''} permission, test your voice and speakers, and measure your connection. Nothing is recorded until the exam starts.</p></div>
  <div class="cklist">${ckList(e).map(item).join('')}</div></div>
  <div class="wizfoot"><p class="sm mut" style="margin:0">${ready ? '✓ All required checks passed.' : 'Required checks must pass before you continue. Recommended ones help the exam run smoothly.'}</p><span class="sp"></span><button class="btn alarm big" data-act="toPractice" ${ready ? '' : 'disabled'}>Continue to practice →</button></div>`;
}
async function netTest() { try { const t = []; for (let i = 0; i < 3; i++) { const s0 = performance.now(); await api('GET', '/api/me', null, { quiet: true }); t.push(performance.now() - s0); } const d = 'x'.repeat(256 * 1024); const s0 = performance.now(); await api('POST', '/api/net-test', { d }); const sec = Math.max(.05, (performance.now() - s0) / 1000); return { ok: true, ms: Math.round(Math.min(...t)), kbps: Math.round(256 / sec) }; } catch { return { ok: false }; } }
async function runCheck() {
  const e = byE(R.examId); R.ck = R.ck || {}; R.ckm = R.ckm || {}; R.running = true; R.spk = null;
  const set = (k, st, m) => { R.ck[k] = st; R.ckm[k] = m; render(); };
  try { if (!R.ac) R.ac = new (window.AudioContext || window.webkitAudioContext)(); R.ac.resume && R.ac.resume(); } catch { }
  render();
  set('browser', 'run', 'Checking…'); await sleep(250);
  const okB = !!(navigator.mediaDevices && navigator.mediaDevices.getUserMedia && window.crypto && crypto.subtle && window.EventSource);
  const ios = /iPhone|iPad|iPod/.test(navigator.userAgent);
  set('browser', okB ? (ios ? 'warn' : 'ok') : 'bad', okB ? browserName() + (ios ? ' — works, but full screen is limited on iPhone and iPad' : ' — supported') : 'Please use the latest Chrome, Edge, Firefox or Safari.');
  set('net', 'run', 'Measuring speed…'); const n = await netTest(); R.net = n;
  set('net', n.ok ? (n.ms < 400 && n.kbps >= 150 ? 'ok' : 'warn') : 'bad', n.ok ? `${n.ms} ms delay · ${n.kbps >= 1000 ? (n.kbps / 1000).toFixed(1) + ' MB/s' : n.kbps + ' KB/s'} upload${n.kbps < 150 || n.ms >= 400 ? ' — slow but usable; move closer to the Wi-Fi' : ''}` : 'Cannot reach the exam server. Check your internet connection.');
  set('cam', 'run', 'Asking for permission — choose Allow…');
  try { if (!R.stream) R.stream = await navigator.mediaDevices.getUserMedia({ video: { width: { ideal: 640 }, height: { ideal: 480 }, facingMode: 'user' }, audio: !!e.mic }); attachCams(); if (!R.hv) { R.hv = document.createElement('video'); R.hv.muted = true; R.hv.playsInline = true; } R.hv.srcObject = R.stream; R.hv.play().catch(() => { }); const tr = R.stream.getVideoTracks()[0]; const st = tr.getSettings ? tr.getSettings() : {}; set('cam', 'ok', (String(tr.label || 'Camera').split(/[\\/]/).pop().replace(/\.\w{2,4}$/, '') || 'Camera') + (st.width ? ` · ${st.width}×${st.height}` : '')); }
  catch (err) { R.stream = null; R.mediaErr = (err && err.name) || 'unavailable'; set('cam', e.camera ? 'bad' : 'warn', permHelp(err)); }
  if (R.stream) { set('face', 'run', 'Look at the camera and keep still…'); await sleep(1200); await calibrate(); } else set('face', 'warn', 'Needs the camera');
  if (e.mic) { if (R.stream && R.stream.getAudioTracks().length) { micMeter('#pmic'); await micTest(); } else set('mic', 'bad', R.stream ? 'No microphone found. Check it is plugged in and allowed.' : 'Allow the camera and microphone first.'); } else set('mic', 'ok', 'Not needed for this exam');
  const ext = window.screen && screen.isExtended; set('display', ext ? 'bad' : 'ok', ext ? 'A second screen is connected. Disconnect it, then try again.' : 'One screen');
  set('fs', document.fullscreenEnabled ? 'ok' : 'warn', document.fullscreenEnabled ? 'Supported' : 'Not supported on this device — the exam still runs');
  if (e.screen && (R.ck.screen !== 'ok' || !R.screen)) set('screen', 'bad', navigator.mediaDevices && navigator.mediaDevices.getDisplayMedia ? 'Press “Share entire screen” and choose Entire screen.' : 'This device cannot share its screen. Use a laptop or desktop.');
  try { if (navigator.getBattery) { const b = await navigator.getBattery(); const p = Math.round(b.level * 100); set('power', b.charging || p >= 40 ? 'ok' : 'warn', b.charging ? `Charging · ${p}%` : `${p}% battery${p < 40 ? ' — plug in your charger' : ''}`); } else set('power', 'ok', 'Not reported — keep your charger nearby'); } catch { set('power', 'ok', 'Not reported'); }
  R.checked = true; R.running = false; render();
  await spkTest();
}
async function micTest() {
  R.ck.mic = 'run'; R.ckm.mic = 'Say “I am ready” out loud now…'; render(); micMeter('#pmic');
  let voiced = 0; const lv = [];
  for (let i = 0; i < 50 && voiced < 400; i++) { await sleep(200); const l = rms(); lv.push(l); const sorted = [...lv].sort((x, y) => x - y); const floor = sorted[Math.floor(sorted.length * 0.2)] || 0; if (l > Math.max(0.015, floor * 2.5)) voiced += 200; }
  const ok = voiced >= 400; R.ck.mic = ok ? 'ok' : 'bad'; R.ckm.mic = ok ? 'Voice heard — microphone works' : 'We could not hear you. Unmute the microphone or move closer, then test again.'; render();
}
function beep() { try { const t = R.ac.currentTime, o = R.ac.createOscillator(), g = R.ac.createGain(); o.frequency.value = 880; g.gain.setValueAtTime(0.0001, t); g.gain.exponentialRampToValueAtTime(0.35, t + 0.02); g.gain.exponentialRampToValueAtTime(0.0001, t + 0.3); o.connect(g); g.connect(R.ac.destination); o.start(t); o.stop(t + 0.32); } catch { } }
async function spkTest() {
  try { if (!R.ac) R.ac = new (window.AudioContext || window.webkitAudioContext)(); await R.ac.resume(); } catch { }
  R.beeps = 2 + Math.floor(Math.random() * 3); R.spk = 'play'; R.ck.spk = 'run'; R.ckm.spk = 'Listen…'; render();
  for (let i = 0; i < R.beeps; i++) { beep(); await sleep(600); }
  R.spk = 'ask'; R.ckm.spk = 'Count the beeps you just heard'; render();
}
/* practice round */
function stepPractice(e) {
  const P = R.pr;
  if (!P) return `<div class="card prac intro"><div class="pracart">${ckIcon('practice')}</div><div><h2>Practice round</h2><p>A short trial run with 2 to 5 general questions — simple sums and patterns, the same kind for everyone. It does not count towards your marks.</p><ul class="ticks"><li>Your camera and proctoring run exactly as in the real exam.</li><li>Try leaving the window once to see the tab-switch warning — here it costs nothing.</li><li>You have 3 minutes. Answer with a tap, or keys A–D.</li></ul><button class="btn alarm big" data-act="pracStart">Start practice round</button></div></div>`;
  if (P.result) { const r = P.result; return `<div class="card prac"><div class="row"><h2 style="margin:0">Practice complete</h2><span class="sp"></span><span class="chip ok">Your setup works</span></div><div class="grid g3">${kpi('Correct', r.correct + ' / ' + r.total)}${kpi('Tab switches', P.tabs, P.tabs ? 'bad' : '')}${kpi('Camera', P.camOff ? 'Interrupted' : 'Stayed on', P.camOff ? 'bad' : '')}</div>${P.tabs ? `<p class="insight">You left the window ${P.tabs} time${P.tabs > 1 ? 's' : ''}. In the real exam ${e.maxTabs ? `only ${e.maxTabs} switch${e.maxTabs > 1 ? 'es are' : ' is'} allowed` : '<b>no switching is allowed</b> — the first switch ' + (e.onExceed === 'submit' ? 'closes the exam' : 'flags your attempt')}.</p>` : ''}<div class="pracrev">${r.review.map((q, i) => `<div class="${q.given === q.answer ? 'ok' : 'bad'}"><b>${i + 1}. ${esc(q.text)}</b><span>${q.given == null ? 'Not answered' : 'You chose ' + esc(q.options[q.given])} ${q.given === q.answer ? '✓' : '· correct: ' + esc(q.options[q.answer])}</span></div>`).join('')}</div><div class="wizfoot"><button class="btn" data-act="pracStart">Practice again</button><span class="sp"></span><button class="btn alarm big" data-act="toRules">Continue to instructions →</button></div></div>`; }
  const q = P.qs[P.i]; const left = Math.max(0, P.end - now());
  return `<div class="pracroom"><div class="card prac"><div class="row"><span class="chip live"><span class="dot"></span>Practice</span><span class="chip">Question ${P.i + 1} of ${P.qs.length}</span><span class="sp"></span><span class="tmr2" id="ptmr">${clock(left / 1000)}</span></div><div class="pdots">${P.qs.map((x, i) => `<i class="${P.answers[x.id] != null ? 'a' : ''} ${i === P.i ? 'c' : ''}"></i>`).join('')}</div><div class="qtext">${esc(q.text)}</div><div class="grid" style="gap:10px">${q.options.map((o, k) => `<button class="ch ${P.answers[q.id] === k ? 'on' : ''}" data-act="pracPick" data-o="${k}"><span class="k">${String.fromCharCode(65 + k)}</span>${esc(o)}</button>`).join('')}</div><div class="row"><button class="btn" data-act="pracNav" data-d="-1" ${P.i ? '' : 'disabled'}>Previous</button><span class="sp"></span>${P.i < P.qs.length - 1 ? '<button class="btn pri" data-act="pracNav" data-d="1">Next</button>' : '<button class="btn alarm" data-act="pracDone">Finish practice</button>'}</div></div><div class="card pracside"><div class="cam"><video class="livecam" autoplay muted playsinline></video><span class="rec chip live"><span class="dot"></span>REC</span></div><p class="sm mut" style="margin:0">Tab switches <b id="ptabs">${P.tabs}</b> · camera ${P.camOff ? '<b class="pill-bad">interrupted</b>' : '<b class="pill-ok">on</b>'}</p></div></div>`;
}
async function pracStart() {
  try { const r = await api('GET', '/api/practice'); R.pr = { id: r.id, qs: r.questions, i: 0, answers: {}, tabs: 0, camOff: false, end: now() + r.minutes * MIN }; if (R.stream && !R.pracCamHook) { R.pracCamHook = 1; R.stream.getVideoTracks().forEach(t => t.addEventListener('ended', () => { if (R.pr) R.pr.camOff = true; })); } render(); } catch (e) { toast(e.message, 'bad'); }
}
async function pracDone() { const P = R.pr; if (!P || P.result || P.sending) return; P.sending = 1; try { P.result = await api('POST', '/api/practice/' + P.id, { answers: P.answers, tabs: P.tabs, camOff: P.camOff }); render(); window.scrollTo(0, 0); } catch (e) { P.sending = 0; toast(e.message, 'bad'); if (e.status === 404) { R.pr = null; render(); } } }
function pracAway() { const P = R.pr; if (S.mode !== 'check' || R.step !== 'practice' || !P || P.result || P.away) return; P.away = now(); }
function pracBack() {
  const P = R.pr; if (!P || !P.away) return; const s0 = Math.round((now() - P.away) / 1000); P.away = 0; P.tabs++; const el = $('#ptabs'); if (el) el.textContent = P.tabs; const e = byE(R.examId);
  modal(`<h2>Practice: you left the window</h2><p>You were away for ${s0} s. The real exam detects this the same way, takes a photo and tells your proctor.</p><p>${e.maxTabs ? `In the real exam you may switch ${e.maxTabs} time${e.maxTabs > 1 ? 's' : ''}; after that your exam ${e.onExceed === 'submit' ? 'closes' : 'is flagged'}.` : `<b>In the real exam no switching is allowed</b> — this would ${e.onExceed === 'submit' ? 'close your exam' : 'flag your attempt'}.`}</p><div class="row"><span class="sp"></span><button class="btn pri" data-act="close">Got it</button></div>`, 'alarm');
}
document.addEventListener('visibilitychange', () => document.hidden ? pracAway() : pracBack());
window.addEventListener('blur', pracAway); window.addEventListener('focus', pracBack);
/* instructions */
function stepRules(e) {
  const sec = Math.max(0, Math.ceil(((R.readUntil || 0) - now()) / 1000)); const acks = R.acks || {}; const nAck = Object.values(acks).filter(Boolean).length;
  const rules = [
    ['tab', e.maxTabs ? `${e.maxTabs} tab switch${e.maxTabs > 1 ? 'es' : ''} allowed` : 'No tab switching', e.maxTabs ? `After each switch you see how many remain. Going past the limit ${e.onExceed === 'submit' ? 'closes your exam' : 'flags your attempt'}.` : `Leaving the exam window even once ${e.onExceed === 'submit' ? '<b>closes your exam</b>' : 'flags your attempt'}.`],
    e.camera && ['cam', 'Camera on until you submit', `Camera off, covered or frozen, face missing or another person each give a warning. After ${e.camWarnings} warning${e.camWarnings === 1 ? '' : 's'}, the next one ${e.camAction === 'submit' ? '<b>closes your exam</b>' : 'flags your attempt'}.`],
    e.mic && ['mic', 'Quiet room', 'Talking and sustained noise are recorded with a photo.'],
    e.fullscreen && ['fs', 'Full screen', 'The exam locks to full screen. Leaving it hides the paper and is recorded.'],
    e.screen && ['screen', 'Entire screen shared', 'Your proctor can see your whole screen until you submit.'],
    ['scan', 'Room scans', e.roomScan === 'checkin' ? 'You scan your room before you start, and again whenever your proctor asks.' : 'Your proctor may ask for a 30-second room scan; the time is added back.'],
    ['lock', 'One device, one window', 'The exam is locked to this browser. Saving, printing and screenshots are blocked and reported.'],
    ['clock', 'The server keeps time', `You have ${e.duration} minutes from the moment you start. Answers save as you go; if your browser closes, sign in again and resume.`],
  ].filter(Boolean);
  return `<div class="facts">${[[e.qCount, 'questions'], [e.duration, 'minutes'], [e.passPct + '%', 'to pass'], [e.negative ? '−' + e.negative * 100 + '%' : 'None', 'negative marking']].map(([v, l]) => `<div><b>${v}</b><span>${l}</span></div>`).join('')}</div>
  <div class="rulegrid">${rules.map(([ic, t, d]) => `<div class="drule"><span class="ckic">${ckIcon(ic)}</span><div><b>${esc(t)}</b><p>${d}</p></div></div>`).join('')}</div>
  <div class="card grid" style="gap:10px"><h3>Before you start</h3>${[['me', `I am ${esc(S.me.name)}, the registered candidate, and I am alone in the room.`], ['rules', 'I have read the instructions and understand what ends an exam.'], ['watch', 'I agree to be monitored by ' + [e.camera && 'camera', e.mic && 'microphone', e.screen && 'screen sharing'].filter(Boolean).join(', ').replace(/, ([^,]*)$/, ' and $1') + ' until I submit.']].map(([k, l]) => `<label class="cb ack"><input type="checkbox" data-ack="${k}" ${acks[k] ? 'checked' : ''}> <span>${l}</span></label>`).join('')}
  ${e.hasCode ? `<label class="f">Access code from your proctor<input id="acode" autocomplete="off" spellcheck="false" maxlength="40" value="${esc(R.code || '')}"></label>` : ''}
  <div class="wizfoot"><button class="btn" data-act="toPractice">← Practice</button><span class="sp"></span><button class="btn alarm big" data-act="checkin" id="startBtn" ${sec > 0 || nAck < 3 ? 'disabled' : ''}>${sec > 0 ? `Please read · ${sec}s` : nAck < 3 ? 'Tick all three boxes' : e.requireAdmit ? 'Check in and wait for the proctor' : 'Start the exam'}</button></div></div>`;
}
function updStart() { const b = $('#startBtn'); if (!b || R.step !== 'rules') return; const e = byE(R.examId); const sec = Math.max(0, Math.ceil(((R.readUntil || 0) - now()) / 1000)); const n = Object.values(R.acks || {}).filter(Boolean).length; b.disabled = sec > 0 || n < 3; b.textContent = sec > 0 ? `Please read · ${sec}s` : n < 3 ? 'Tick all three boxes' : e.requireAdmit ? 'Check in and wait for the proctor' : 'Start the exam'; }
function ensureCv() { if (!R.cv) { R.cv = document.createElement('canvas'); R.cv.width = 80; R.cv.height = 60; R.cx = R.cv.getContext('2d', { willReadFrequently: true }); } }
function sample(v) { ensureCv(); R.cx.drawImage(v, 0, 0, 80, 60); const d = R.cx.getImageData(0, 0, 80, 60).data; let br = 0, sk = 0, sx = 0; for (let i = 0, p = 0; i < d.length; i += 4, p++) { const r = d[i], g = d[i + 1], b = d[i + 2]; br += r + g + b; const px = p % 80, py = (p / 80) | 0; if (py > 4 && py < 56 && r > 95 && g > 40 && b > 20 && r > g && r > b && r - g > 15 && Math.max(r, g, b) - Math.min(r, g, b) > 15) { sk++; sx += px; } } return { br: br / 14400, skin: sk / 4800, cx: sk ? sx / sk : 40, d }; }
async function calibrate() { let v = document.querySelector('video.livecam'); for (let i = 0; i < 20 && (!v || v.readyState < 2); i++) { await sleep(300); v = document.querySelector('video.livecam'); } if (!v || v.readyState < 2) { R.ck.face = 'warn'; R.ckm.face = 'Camera picture not ready'; render(); return; } const s = []; for (let i = 0; i < 6; i++) { s.push(sample(v)); await sleep(250); } R.base = { skin: avg(s.map(x => x.skin)), cx: avg(s.map(x => x.cx)), br: avg(s.map(x => x.br)) }; const ok = R.base.br > 35 && R.base.skin > 0.015; R.ck.face = ok ? 'ok' : 'warn'; R.ckm.face = R.base.br <= 35 ? 'Too dark — turn on a light in front of you' : ok ? 'Face found and well lit' : 'Face unclear — centre your face in the oval'; render(); }
function micMeter(sel) { if (!R.stream || !R.stream.getAudioTracks().length) return; try { if (!R.ac) R.ac = new (window.AudioContext || window.webkitAudioContext)(); if (!R.an) { const src = R.ac.createMediaStreamSource(R.stream); R.an = R.ac.createAnalyser(); R.an.fftSize = 512; src.connect(R.an); R.buf = new Float32Array(512); } R.meterSel = sel; } catch { } }
function rms() { if (!R.an) return 0; R.an.getFloatTimeDomainData(R.buf); let s = 0; for (const x of R.buf) s += x * x; return Math.sqrt(s / R.buf.length); }
function grab(w = 160, h = 120, q = .55) { try { const v = [$('#rv'), document.querySelector('video.livecam'), $('#lv'), R.hv].find(x => x && x.readyState >= 2); if (!R.stream || !v || v.readyState < 2) return null; const c = document.createElement('canvas'); c.width = w; c.height = h; const x = c.getContext('2d'); x.translate(w, 0); x.scale(-1, 1); x.drawImage(v, 0, 0, w, h); return c.toDataURL('image/jpeg', q); } catch { return null; } }
async function checkin() {
  const e = byE(R.examId);
  if (Object.values(R.acks || {}).filter(Boolean).length < 3) { toast('Tick all three boxes first.', 'bad'); return; }
  if (e.fullscreen && document.documentElement.requestFullscreen) { try { await document.documentElement.requestFullscreen(); R.fsOk = true; } catch { R.fsOk = false; } }
  R.code = $('#acode') ? $('#acode').value : '';
  const photo = grab(320, 240, .6);
  try {
    const st = await api('POST', `/api/exams/${encodeURIComponent(e.id)}/checkin`, { accessCode: R.code, fp: await fingerprint(), photo, cam: !!R.stream, preflight: { score: readiness(e), checks: R.ck || {}, ms: (R.net || {}).ms || 0, kbps: (R.net || {}).kbps || 0 } });
    R.aid = st.id;
    if (e.roomScan === 'checkin' && st.status === 'lobby') await runScan('checkin');
    await afterState(st);
  } catch (err) { if (document.fullscreenElement) document.exitFullscreen().catch(() => { }); toast(err.message, 'bad'); if (err.data && err.data.needPractice) { R.step = 'practice'; R.pr = null; render(); } }
}
async function afterState(st) {
  R.st = st;
  if (st.status === 'lobby') { S.mode = 'lobby'; render(); startLobby(); return; }
  if (st.status === 'ready') { let s2; try { s2 = await api('POST', `/api/attempts/${R.aid}/begin`); } catch (e) { if (e.data && e.data.needScan) { if (await runScan('checkin')) return afterState(st); return; } throw e; } return afterState(s2); }
  if (st.status === 'in-progress') { enterRoom(st); return; }
  showEnd(st);
}

/* ---------------- exam: lobby ---------------- */
function vLobby() {
  after.push(() => { const v = $('#lv'); if (v && R.stream) { v.srcObject = R.stream; v.play().catch(() => { }); } });
  return `<div class="lobby"><div class="row">${logo(32)}<b class="disp" style="font-size:20px">${esc(S.cfg.org)}</b></div><h1>Waiting for your proctor</h1><p class="mut">Your check-in photo has been sent. Stay in front of the camera — the exam opens by itself when you are admitted.</p><div class="cam"><video id="lv" autoplay muted playsinline></video></div><div class="spin" role="status" aria-label="Waiting"></div><p class="sm mut" id="lobbyMsg">${esc(R.st.rules.title)}</p></div>`;
}
function startLobby() {
  R.loops = R.loops || [];
  const beat = async () => {
    if (S.mode !== 'lobby') return;
    try { const r = await api('POST', `/api/attempts/${R.aid}/heartbeat`, { frame: grab(), cam: !!R.stream }); for (const c of r.cmds || []) if (c.t === 'msg') toast('Proctor: ' + c.text);
      if (r.scanReq && !R.scanning && R.scanDone !== r.scanReq) runScan(r.scanReq);
      if (r.status === 'ready') { (R.loops || []).forEach(clearInterval); R.loops = []; toast('You have been admitted. Good luck!'); const st = await api('POST', `/api/attempts/${R.aid}/begin`); afterState(st); }
      else if (r.status === 'rejected') { (R.loops || []).forEach(clearInterval); R.loops = []; S.mode = null; resetR(); await loadData(); render(); modal(`<h2>Entry refused</h2><p>${esc(r.endReason || 'Your proctor could not confirm your identity.')}</p><div class="row"><span class="sp"></span><button class="btn pri" data-act="close">OK</button></div>`, 'alarm'); }
    } catch (e) { if (e.status === 409) toast(e.message, 'bad'); }
  };
  beat(); R.loops.push(setInterval(beat, 3000));
}

/* ---------------- exam: room ---------------- */
function enterRoom(st) {
  R.st = st; R.paper = st.paper; R.answers = st.answers || {}; R.flags = st.flags || {}; R.i = 0; R.active = true; R.away = 0; R.cnt = {}; R.lastAct = now(); R.qStart = now(); R.msgs = []; R.pending = new Map(); R.skew = st.now - now(); R.deadline = st.deadline; R.lights = {}; R.rules = st.rules; R.tabsUsed = st.tabsUsed; R.integrity = st.integrity; R.camMisses = st.camMisses || 0; R.camLimit = st.camLimit;
  S.mode = 'room'; renderRoom(); startLoops();
}
function renderRoom() {
  const u = S.me;
  $('#app').innerHTML = `<div class="room"><div class="wm" aria-hidden="true">${Array.from({ length: 40 }, () => `<span>${esc(u.username)} · ${esc(u.name)}</span>`).join('')}</div>
  <div class="rtop">${logo(26)}<div class="who" style="min-width:0"><b>${esc(R.rules.title)}</b><div class="sm" style="color:#8fb4c1">${esc(u.name)} · ${esc(u.username)} · <span class="save" id="saveSt">All answers saved</span></div></div><span class="sp"></span><span class="chip" id="tabChip"></span><span class="chip" id="camChip" hidden></span><span class="chip" id="intChip"></span><span class="tmr" id="tmr">--:--</span><button class="btn sm ghost rbtn" data-act="hand" style="color:#dff1f7;border-color:#2b5d6f">${icon('hand')}<span>Ask proctor</span></button><button class="btn sm alarm" data-act="submitAsk">Submit</button></div>
  <div class="rbody"><section class="qbox" id="qbox"></section><aside class="side"><div class="card camcard" style="padding:12px;display:grid;gap:10px"><div class="cam">${R.stream ? '<video id="rv" autoplay muted playsinline></video>' : '<div class="feed" style="height:100%">Camera not required</div>'}<span class="rec chip live"><span class="dot"></span>REC</span></div><div class="lvl"><i id="rmic"></i></div><div class="lights" id="lights"></div></div>
  <div class="card palcard" style="padding:14px"><div class="row"><h3 style="margin:0">Questions</h3><span class="sp"></span><button class="btn sm ghost onlyphone" data-act="togglePal">Close</button></div><div class="pal" id="pal" style="margin-top:10px"></div><p class="sm mut" style="margin-top:8px"><span id="ansCount"></span> · pink dot = flagged · keys A–D and ← →</p></div>
  <div class="card" style="padding:14px"><h3>Messages from proctor</h3><div id="msgs" class="sm mut">None yet.</div></div></aside></div>
  <nav class="rnav"><button class="btn" data-act="qnav" data-d="-1">Previous</button><button class="btn pri" data-act="togglePal">Questions</button><button class="btn" data-act="qnav" data-d="1">Next</button></nav></div>`;
  if (R.rules.screen && !R.screen) screenBlock();
  if (R.stream) { const v = $('#rv'); v.srcObject = R.stream; v.play().catch(() => { }); }
  micMeter('#rmic'); renderQ(); updRoom();
}
const answered = q => { const v = R.answers[q.id]; if (v === undefined || v === null || v === '') return false; if (Array.isArray(v)) return v.length > 0; if (q.type === 'code') return String(v).trim() !== '' && String(v).trim() !== String(q.starter || '').trim(); return true; };
function qBody(q, v) {
  if (q.type === 'mcq' || q.type === 'tf') return `<div class="grid" style="gap:10px">${q.options.map((o, k) => `<button class="ch ${v !== undefined && +v === o.i ? 'on' : ''}" data-act="pick" data-o="${o.i}"><span class="k">${String.fromCharCode(65 + k)}</span>${esc(o.t)}</button>`).join('')}${v !== undefined ? '<div><button class="btn sm ghost" data-act="clearAns">Clear answer</button></div>' : ''}</div>`;
  if (q.type === 'msq') { const sel = new Set(v || []); return `<p class="sm mut" style="margin:0">Select all that apply${q.pick ? '' : ''}. Partly right earns part marks; any wrong choice scores as wrong.</p><div class="grid" style="gap:10px">${q.options.map((o, k) => `<button class="ch msq ${sel.has(o.i) ? 'on' : ''}" data-act="pickm" data-o="${o.i}" aria-pressed="${sel.has(o.i)}"><span class="k sq">${sel.has(o.i) ? '✓' : String.fromCharCode(65 + k)}</span>${esc(o.t)}</button>`).join('')}${sel.size ? '<div><button class="btn sm ghost" data-act="clearAns">Clear answer</button></div>' : ''}</div>`; }
  if (q.type === 'num') return `<label class="f numans">Your answer<span class="numwrap"><input id="sa" data-ans="${esc(q.id)}" inputmode="decimal" autocomplete="off" value="${esc(v ?? '')}" placeholder="Type a number">${q.unit ? `<b>${esc(q.unit)}</b>` : ''}</span></label>`;
  if (q.type === 'fill') return `<label class="f">Fill in the blank<input id="sa" data-ans="${esc(q.id)}" autocomplete="off" spellcheck="false" value="${esc(v ?? '')}" placeholder="Type the missing word or phrase"></label>`;
  if (q.type === 'code') { const code = v != null ? v : (q.starter || ''); const lines = Math.max(18, code.split('\n').length + 2);
    return `<div class="ide"><div class="idebar"><span class="chip live">${esc(q.langLabel)}</span><span class="sm" style="color:#8fb4c1">${q.timeLimit}s per test · ${q.samples.length} sample test${q.samples.length === 1 ? '' : 's'}${q.hiddenCount ? ` + ${q.hiddenCount} hidden` : ''}</span><span class="sp"></span><button class="btn sm ghost" data-act="codeReset" style="color:#dff1f7;border-color:#2b5d6f">Reset</button><button class="btn sm alarm" data-act="codeRun">▶ Run</button></div>
    <div class="editor"><pre class="gutter" id="gut" aria-hidden="true">${Array.from({ length: lines }, (_, i) => i + 1).join('\n')}</pre><textarea id="sa" class="code" data-ans="${esc(q.id)}" data-code="1" spellcheck="false" autocapitalize="off" autocomplete="off" wrap="off" aria-label="Code editor">${esc(code)}</textarea></div>
    <div class="iotabs"><button class="${R.io !== 'custom' ? 'on' : ''}" data-act="ioTab" data-v="samples">Sample tests</button><button class="${R.io === 'custom' ? 'on' : ''}" data-act="ioTab" data-v="custom">Custom input</button><span class="sp"></span><span class="sm mut" id="runsLeft"></span></div>
    ${R.io === 'custom' ? `<textarea id="custIn" class="mono" spellcheck="false" placeholder="Type the input your program should read, then press Run" style="min-height:80px">${esc(R.cust || '')}</textarea>` : `<div class="samples">${q.samples.map((t, i) => `<div><b class="sm">Sample ${i + 1}</b><div class="io2"><div><span>Input</span><pre>${esc(t.input || '(none)')}</pre></div><div><span>Expected output</span><pre>${esc(t.output)}</pre></div></div></div>`).join('')}</div>`}
    <div id="runout" class="runout">${R.runOut && R.runOut.qid === q.id ? R.runOut.html : '<p class="sm mut" style="margin:0">Press ▶ Run to compile your program and try it. Your marks come from all tests, including hidden ones, when you submit.</p>'}</div></div>`; }
  return `<textarea id="sa" data-ans="${esc(q.id)}" style="min-height:220px" maxlength="20000" placeholder="Type your answer in full sentences. Pasting is disabled." spellcheck="false" autocomplete="off">${esc(v || '')}</textarea><p class="sm mut" id="wc">${String(v || '').trim().split(/\s+/).filter(Boolean).length} words</p>`;
}
function runHtml(r) {
  if (!r.compile.ok) return `<div class="rhead bad">Compilation failed</div><pre class="out bad">${esc(r.compile.error)}</pre>`;
  const st = { ok: 'Passed', 'wrong-answer': 'Wrong output', timeout: 'Time limit exceeded', memory: 'Memory limit exceeded', 'runtime-error': 'Runtime error', 'output-limit': 'Too much output', error: 'Error' };
  if (r.custom) { const x = r.results[0]; return `<div class="rhead ${x.status === 'ok' ? 'ok' : 'bad'}">${x.status === 'ok' ? 'Ran successfully' : st[x.status] || x.status} · ${x.ms} ms</div><div class="io2"><div><span>Output</span><pre class="out">${esc(x.got || '(no output)')}</pre></div>${x.err ? `<div><span>Errors</span><pre class="out bad">${esc(x.err)}</pre></div>` : ''}</div>`; }
  return `<div class="rhead ${r.passed === r.total ? 'ok' : 'bad'}">${r.passed} of ${r.total} sample tests passed</div>${r.results.map((x, i) => `<details ${x.ok ? '' : 'open'} class="tres ${x.ok ? 'ok' : 'bad'}"><summary><b>${x.ok ? '✓' : '✕'}</b> Sample ${i + 1} — ${st[x.status] || x.status} · ${x.ms} ms</summary><div class="io2"><div><span>Input</span><pre>${esc(x.input || '(none)')}</pre></div><div><span>Expected</span><pre>${esc(x.expected)}</pre></div><div><span>Your output</span><pre class="out">${esc(x.got || '(no output)')}</pre></div></div>${x.err ? `<pre class="out bad">${esc(x.err)}</pre>` : ''}</details>`).join('')}`;
}
function renderQ() {
  const q = R.paper[R.i]; if (!q) return; const v = R.answers[q.id];
  $('#qbox').innerHTML = `<div class="row">${q.section ? `<span class="chip sec">${esc(q.section)}</span>` : ''}<span class="chip">Question ${R.i + 1} of ${R.paper.length}</span><span class="chip">${QT[q.type] || ''}</span><span class="chip">${q.marks} mark${q.marks === 1 ? '' : 's'}</span>${['mcq', 'tf', 'msq'].includes(q.type) && R.rules.negative ? `<span class="chip warn">−${q.marks * R.rules.negative} if wrong</span>` : ''}<span class="sp"></span><button class="btn sm ${R.flags[q.id] ? 'alarm' : ''}" data-act="flag">${R.flags[q.id] ? 'Flagged' : 'Flag for review'}</button></div>
  <div class="qtext">${esc(q.text)}</div>
  ${qBody(q, v)}
  <div class="row navrow"><button class="btn" data-act="qnav" data-d="-1" ${R.i ? '' : 'disabled'}>Previous</button><span class="sp"></span>${R.i < R.paper.length - 1 ? '<button class="btn pri" data-act="qnav" data-d="1">Next</button>' : '<button class="btn alarm" data-act="submitAsk">Review & submit</button>'}</div>`;
  $('#pal').innerHTML = R.paper.map((x, i) => `<button class="${answered(x) ? 'a' : ''} ${R.flags[x.id] ? 'f' : ''} ${i === R.i ? 'c' : ''}" data-act="qgo" data-i="${i}" aria-label="Question ${i + 1}">${i + 1}</button>`).join('');
  $('#ansCount').textContent = R.paper.filter(answered).length + ' of ' + R.paper.length + ' answered';
}
function updRoom() {
  const t = $('#tmr'); if (!t) return; const left = (R.deadline - (now() + R.skew)) / 1000; t.textContent = clock(left); t.classList.toggle('low', left < 300);
  const rem = R.rules.maxTabs - R.tabsUsed; const tc = $('#tabChip'); tc.className = 'chip ' + (rem <= 0 ? 'bad' : rem === 1 ? 'warn' : ''); tc.textContent = R.rules.maxTabs ? 'Tab switches left: ' + Math.max(0, rem) : 'No tab switching';
  const cc = $('#camChip'); if (cc && R.camLimit != null) { const cl = R.camLimit - R.camMisses; cc.hidden = false; cc.className = 'chip ' + (cl <= 0 ? 'bad' : cl === 1 ? 'warn' : ''); cc.textContent = 'Camera warnings left: ' + Math.max(0, cl); }
  const [, rc] = risk(R.integrity); const ic = $('#intChip'); ic.className = 'chip ' + rc; ic.textContent = 'Integrity ' + R.integrity;
  const L = R.lights; $('#lights').innerHTML = [['face', 'Face'], ['people', 'People'], ['focus', 'Focus'], ['audio', 'Audio'], ['display', 'Display'], ['net', 'Server']].map(([k, l]) => `<div class="lt ${L[k] === 'w' ? 'w' : L[k] === 'b' ? 'b' : ''}"><span class="dot"></span>${l}</div>`).join('');
  const ss = $('#saveSt'); if (ss) { const n = R.pending.size; ss.textContent = n ? (R.lights.net === 'b' ? `Offline — ${n} answer${n > 1 ? 's' : ''} waiting` : 'Saving…') : 'All answers saved'; ss.className = 'save ' + (R.lights.net === 'b' ? 'bad' : ''); }
}
function camWarn(n, lim, why) {
  const left = lim - n;
  modal(`<h2>Camera warning ${n} of ${lim}</h2><p>${esc(why || 'Your camera picture was lost or your face was not visible.')}</p><p><b>Your camera must stay on with your face in view until you submit.</b></p><div class="grid g3">${kpi('Warnings used', n + ' of ' + lim, 'bad')}${kpi('Warnings left', Math.max(0, left), left <= 1 ? 'bad' : '')}</div><p>${left <= 0 ? '<b>That was your last warning.</b> The next camera problem ' + (R.rules.camAction === 'flag' ? 'flags your attempt.' : 'closes your exam automatically.') : 'After ' + left + ' more, your exam ' + (R.rules.camAction === 'flag' ? 'is flagged for review.' : 'closes automatically.')}</p><div class="row"><span class="sp"></span><button class="btn pri" data-act="close">I understand</button></div>`, 'alarm');
}
function applyState(st, why) { if (!st) return; if (st.camLimit != null) { R.camLimit = st.camLimit; if (st.camMisses > (R.camMisses || 0) && !FINAL.has(st.status)) { R.camMisses = st.camMisses; camWarn(st.camMisses, st.camLimit, why || (st.camMisses ? 'Your camera was off or no picture reached the server.' : '')); } R.camMisses = st.camMisses; } if (st.deadline) R.deadline = st.deadline; if (st.now) R.skew = st.now - now(); if (st.tabsUsed != null) R.tabsUsed = st.tabsUsed; if (st.integrity != null) R.integrity = st.integrity; if (FINAL.has(st.status)) { endRoom(st); return true; } updRoom(); return false; }
async function report(type, detail, withSnap = true) {
  if (!R.active) return null; const t = now(); R.lastRep = R.lastRep || {}; if (type !== 'tab' && R.lastRep[type] && t - R.lastRep[type] < 8000) return null; R.lastRep[type] = t;
  try { const st = await api('POST', `/api/attempts/${R.aid}/event`, { type, detail, snap: withSnap ? grab() : null }); applyState(st, detail); return st; } catch (e) { if (e.data && e.data.state) applyState(e.data.state); return null; }
}
async function saveAnswer(qid) {
  const q = R.paper.find(x => x.id === qid); const ms = now() - R.qStart; R.qStart = now();
  R.pending.set(qid, { qid, value: R.answers[qid] ?? null, ms }); updRoom(); await flushAnswers();
}
async function flushAnswers() {
  if (R.flushing) return; R.flushing = true;
  try { for (const [qid, p] of [...R.pending]) { try { await api('POST', `/api/attempts/${R.aid}/answer`, p); if (R.pending.get(qid) === p) R.pending.delete(qid); R.lights.net = ''; } catch (e) { if (e.data && e.data.state) { applyState(e.data.state); break; } if (e.status === 0) { R.lights.net = 'b'; break; } R.pending.delete(qid); toast(e.message, 'bad'); } } }
  finally { R.flushing = false; if (R.active) updRoom(); }
}
function startLoops() {
  R.loops = []; const iv = (f, ms) => R.loops.push(setInterval(f, ms));
  iv(() => { if (!R.active) return; const left = R.deadline - (now() + R.skew); if (left < 300000 && !R.w5) { R.w5 = 1; toast('5 minutes left', 'warn'); } if (left < 60000 && !R.w1) { R.w1 = 1; toast('1 minute left — answers save as you go', 'bad'); } if (left < -3000 && !R.ending) { R.ending = 1; submit(true); }
    if (now() - R.lastAct > 120000) { report('idle', 'No activity for 2 minutes', false); R.lastAct = now(); }
    if (window.screen && screen.isExtended) { R.lights.display = 'b'; report('display', 'Extended desktop detected'); } else R.lights.display = '';
    if (!document.fullscreenElement && window.outerWidth - window.innerWidth > 200) report('devtools', 'Docked panel detected beside the page', false);
    if (window.outerWidth && screen.availWidth && window.outerWidth < screen.availWidth * .6) report('resize', 'Window is ' + Math.round(window.outerWidth / screen.availWidth * 100) + '% of screen width', false);
    updRoom(); }, 1000);
  const hbLoop = async () => { if (!R.active) return; await heartbeat(); if (R.active) R.hbT = setTimeout(hbLoop, R.fast ? 1000 : 3000); }; hbLoop();
  if (R.stream) { iv(camTick, 1000); if ('FaceDetector' in window) { try { R.fd = new FaceDetector({ fastMode: true, maxDetectedFaces: 4 }); } catch { } } R.stream.getVideoTracks().forEach(t => t.addEventListener('ended', () => { report('nocam', 'Camera was switched off or unplugged'); camBlock(); })); }
  if (R.an && R.rules.mic) { R.loud = []; iv(() => { const l = rms(); R.nb = R.nb == null ? l : Math.min(R.nb * 0.995 + l * 0.005, Math.max(R.nb, l)); const m = $('#rmic'); if (m) m.style.width = Math.min(100, l * 600) + '%'; R.loud.push(l > Math.max(0.045, (R.nb || 0) * 4)); if (R.loud.length > 12) R.loud.shift(); const n = R.loud.filter(Boolean).length; R.lights.audio = n >= 8 ? 'b' : n >= 4 ? 'w' : ''; if (n >= 8) { report('voice', 'Sustained voice or noise for ~3 s'); R.loud = []; } }, 250); }
}
async function heartbeat() {
  if (!R.active) return;
  try {
    const q = R.paper[R.i] || {};
    const r = await api('POST', `/api/attempts/${R.aid}/heartbeat`, { frame: R.fast ? grab(320, 240, .5) : grab(), screen: R.fast ? grabScreen() : null, cam: !!(R.stream && R.stream.active), screenOn: !!(R.screen && R.screen.active), ui: { q: R.i, qid: q.id, focus: !R.away && !document.hidden, fs: !!document.fullscreenElement, scanning: !!R.scanning } });
    R.lights.net = ''; R.fast = !!r.fast; if (R.pending.size) flushAnswers();
    if (r.scanReq && !R.scanning && R.scanDone !== r.scanReq) runScan(r.scanReq);
    for (const c of r.cmds || []) {
      if (c.t === 'msg') { R.msgs.unshift({ t: now(), text: c.text }); $('#msgs').innerHTML = R.msgs.map(x => `<p><b>${fmtT(x.t)}</b> ${esc(x.text)}</p>`).join(''); modal(`<h2>Message from your proctor</h2><p style="font-size:18px">${esc(c.text)}</p><div class="row"><span class="sp"></span><button class="btn pri" data-act="close">OK</button></div>`); }
      if (c.t === 'extend') toast(`Your proctor added ${c.min} minutes`);
    }
    applyState(r);
  } catch (e) { if (e.status === 0) { R.lights.net = 'b'; updRoom(); } else if (e.status === 409) { R.active = false; modal(`<h2>Exam locked</h2><p>${esc(e.message)}</p>`, 'alarm'); } }
}
async function camTick() {
  const v = $('#rv'); if (!v || v.readyState < 2 || R.scanning) return; const s = sample(v); const B = R.base || { skin: s.skin, cx: 40, br: s.br }; const c = R.cnt;
  c.dark = s.br < 25 ? (c.dark || 0) + 1 : 0; if (c.dark >= 3) { report('cam', 'Image almost black — camera covered?'); c.dark = 0; }
  if (R.prev) { let df = 0; for (let i = 0; i < s.d.length; i += 16) df += Math.abs(s.d[i] - R.prev[i >> 4]); df /= s.d.length / 16; c.frz = df < 0.03 ? (c.frz || 0) + 1 : 0; /* only truly identical frames (a photo or a virtual camera) — real sensors always have some noise */ if (c.frz >= 20) { report('frozen', 'Video unchanged for 20 s — still image?'); c.frz = 0; } }
  R.prev = new Uint8Array(s.d.length / 16); for (let i = 0; i < s.d.length; i += 16) R.prev[i >> 4] = s.d[i];
  if (R.fd) { try { const f = await R.fd.detect(v); c.nf = f.length === 0 ? (c.nf || 0) + 1 : 0; R.lights.face = f.length ? '' : 'w'; R.lights.people = f.length > 1 ? 'b' : ''; if (f.length > 1) report('multi', f.length + ' faces in frame'); if (c.nf >= 4) { report('noface', 'No face for 4 s'); c.nf = 0; R.lights.face = 'b'; } return; } catch { R.fd = null; } }
  if (B.skin > 0.012) { const low = s.skin < B.skin * 0.25; c.nf = low ? (c.nf || 0) + 1 : 0; R.lights.face = low ? 'w' : ''; if (c.nf >= 5) { report('noface', 'Face region empty for 5 s'); c.nf = 0; R.lights.face = 'b'; }
    const off = !low && Math.abs(s.cx - B.cx) > 16; c.lk = off ? (c.lk || 0) + 1 : 0; R.lights.focus = off ? 'w' : R.away ? 'b' : ''; if (c.lk >= 4) { report('look', 'Head turned away for 4 s'); c.lk = 0; }
    if (s.skin > B.skin * 2.3 && s.skin > 0.08) { c.mp = (c.mp || 0) + 1; if (c.mp >= 3) { report('multi', 'Much more face area than at check-in — another person?'); c.mp = 0; } } else c.mp = 0; }
}
function camBlock() { if ($('#camb')) return; const b = document.createElement('div'); b.className = 'block'; b.id = 'camb'; b.innerHTML = '<h2>Your camera stopped</h2><p>This exam needs the camera. Reconnect it and press the button — the clock is still running.</p><button class="btn alarm">Reconnect camera</button>'; document.body.appendChild(b); b.querySelector('button').onclick = async () => { try { const s = await navigator.mediaDevices.getUserMedia({ video: { width: 320, height: 240 }, audio: !!R.rules.mic }); R.stream = s; const v = $('#rv'); if (v) { v.srcObject = s; v.play().catch(() => { }); } s.getVideoTracks().forEach(t => t.addEventListener('ended', () => { report('nocam', 'Camera stopped again'); camBlock(); })); b.remove(); } catch { toast('Camera still unavailable', 'bad'); } }; }
async function registerSwitch(secs) {
  const st = await report('tab', 'Away for ' + Math.round(secs) + ' s'); if (!st || !R.active) return;
  const used = R.tabsUsed, max = R.rules.maxTabs, rem = max - used; if (!R.active) return;
  if (rem < 0) { modal(`<h2>Limit passed — attempt flagged</h2><p>You have switched away <b>${used}</b> times; ${max} were allowed. You may continue, but this attempt goes to the examiner for review.</p><div class="row"><span class="sp"></span><button class="btn pri" data-act="close">Continue the exam</button></div>`, 'alarm'); return; }
  modal(`<h2>You left the exam window</h2><p>You were away for <b>${Math.round(secs)} seconds</b>. A photo was taken and your proctor has been notified.</p><div class="grid g3">${kpi('Switches used', used + ' of ' + max, 'bad')}${kpi('Switches remaining', rem, rem <= 1 ? 'bad' : '')}</div><p>${rem === 0 ? '<b>That was your last allowed switch.</b> The next one will ' + (R.rules.onExceed === 'submit' ? 'submit your exam automatically.' : 'flag your attempt.') : 'After ' + rem + ' more, your exam will ' + (R.rules.onExceed === 'submit' ? 'be submitted automatically.' : 'be flagged.')}</p><div class="row"><span class="sp"></span><button class="btn pri" data-act="close">Back to my exam</button></div>`, 'alarm');
}
async function submit(auto) {
  R.active = false; const ta = $('#sa'); if (ta && R.paper[R.i]) { R.answers[R.paper[R.i].id] = ta.value; R.pending.set(R.paper[R.i].id, { qid: R.paper[R.i].id, value: ta.value, ms: 0 }); }
  R.active = true; await flushAnswers(); R.active = false;
  try { const st = await api('POST', `/api/attempts/${R.aid}/submit`, {}); endRoom(st); } catch (e) { if (e.data && e.data.state) endRoom(e.data.state); else { R.active = true; toast(e.message + (auto ? '' : ' — try again'), 'bad'); } }
}
async function endRoom(st) {
  if (R.ended) return; R.ended = true; R.active = false; resetR(); if (document.fullscreenElement) document.exitFullscreen().catch(() => { }); const b = $('#fsb'); b && b.remove(); const c = $('#camb'); c && c.remove();
  S.mode = null; S.view = 'results'; await loadData().catch(() => { }); render(); showEnd(st);
}
function showEnd(st) {
  const ok = st.status === 'submitted';
  modal(`<h2>${ok ? 'Exam submitted' : st.status === 'rejected' ? 'Entry refused' : 'Your exam was ended'}</h2>${st.endReason ? `<p class="${ok ? 'mut' : 'err'}">${esc(st.endReason)}</p>` : ''}${st.pending ? `<p class="insight">Your answers are safely recorded. ${esc(st.pendingWhy && /program/i.test(st.pendingWhy) ? 'Your programs are being compiled and tested against every test case — your marks appear on the Results page in a few seconds.' : 'Marks are released after your examiner reviews the attempt.')}</p>` : st.score != null ? `<div class="grid g3">${kpi('Score', st.score + ' / ' + st.max)}${kpi('Percent', st.pct + '%')}${kpi('Integrity', st.integrity, st.integrity < 60 ? 'bad' : '')}</div><p class="sm">Certificate <span class="code">${esc(st.cert)}</span></p>` : ''}<div class="row"><span class="sp"></span><button class="btn pri" data-act="close">Done</button></div>`);
}

/* ---------------- screen sharing ---------------- */
async function shareScreen(fromBlock) {
  const e = byE(R.examId) || {};
  if (!navigator.mediaDevices || !navigator.mediaDevices.getDisplayMedia) { R.scrErr = 'This device cannot share its screen. Use a laptop or desktop computer for this exam.'; R.ck = R.ck || {}; R.ckm = R.ckm || {}; R.ck.screen = 'bad'; R.ckm.screen = 'Not supported here'; if (!fromBlock) render(); else toast(R.scrErr, 'bad'); return false; }
  try {
    const st = await navigator.mediaDevices.getDisplayMedia({ video: { displaySurface: 'monitor', frameRate: 5 }, audio: false, monitorTypeSurfaces: 'include', selfBrowserSurface: 'exclude', surfaceSwitching: 'exclude' });
    const tr = st.getVideoTracks()[0]; const set = tr.getSettings ? tr.getSettings() : {};
    if (set.displaySurface && set.displaySurface !== 'monitor') { st.getTracks().forEach(t => t.stop()); R.scrErr = 'Please choose “Entire screen”, not a window or a tab.'; if (!fromBlock) render(); else toast(R.scrErr, 'bad'); return false; }
    try { R.screen && R.screen.getTracks().forEach(t => t.stop()); } catch { }
    R.screen = st; const v = document.createElement('video'); v.muted = true; v.playsInline = true; v.srcObject = st; v.play().catch(() => { }); R.sv = v;
    tr.addEventListener('ended', () => { if (R.screen !== st) return; R.screen = null; if (R.active) { report('screen', 'Screen sharing was stopped'); screenBlock(); } });
    R.scrErr = ''; R.ck = R.ck || {}; R.ckm = R.ckm || {}; R.ck.screen = 'ok'; R.ckm.screen = 'Entire screen'; if (!fromBlock && S.mode === 'check') render(); return true;
  } catch { R.scrErr = 'Screen sharing was cancelled. It is required for this exam.'; if (!fromBlock) render(); return false; }
}
function grabScreen() { try { const v = R.sv; if (!R.screen || !v || v.readyState < 2 || !v.videoWidth) return null; const w = 480, h = Math.round(w * v.videoHeight / v.videoWidth); const c = document.createElement('canvas'); c.width = w; c.height = h; c.getContext('2d').drawImage(v, 0, 0, w, h); return c.toDataURL('image/jpeg', .5); } catch { return null; } }
function screenBlock() { if ($('#scrb')) return; const b = document.createElement('div'); b.className = 'block'; b.id = 'scrb'; b.innerHTML = '<h2>Screen sharing is required</h2><p>Your exam is hidden until you share your <b>entire screen</b> again. The clock is still running.</p><button class="btn alarm">Share entire screen</button>'; document.body.appendChild(b); b.querySelector('button').onclick = async () => { if (await shareScreen(true)) b.remove(); }; }

/* ---------------- guided room scan ---------------- */
const SCAN_STEPS = [['Your desk', 'Show your desk surface, keyboard and everything on it.', 5], ['Left side', 'Slowly turn to show the wall on your left.', 5], ['Behind you', 'Keep turning — show the room behind you, including the door.', 6], ['Right side', 'Continue round to the wall on your right.', 5], ['Under the desk', 'Tilt down to show the floor and under your desk.', 4], ['Ears and hands', 'Face the camera. Show both ears (no earphones) and both hands, front and back.', 5]];
function runScan(scanId) {
  return new Promise(resolve => {
    if (R.scanning || !R.aid) return resolve(false);
    R.scanning = scanId;
    const ov = document.createElement('div'); ov.className = 'scanov'; ov.setAttribute('role', 'dialog');
    ov.innerHTML = `<div class="scanbox"><div class="row"><span class="chip live"><span class="dot"></span>Room scan</span><span class="sp"></span><span class="sm">${scanId === 'checkin' ? 'Required before you start' : 'Requested by your proctor — the time is added back to your clock'}</span></div><div class="scancam"><video autoplay muted playsinline></video><ol class="scsteps">${SCAN_STEPS.map(x => `<li>${esc(x[0])}</li>`).join('')}</ol></div><h2 id="scH">Get ready</h2><p id="scP">You will be guided for about 30 seconds. On a laptop, lift and turn it slowly. On a phone or tablet you can switch to the back camera.</p><div class="scbar"><i id="scB"></i></div><div class="row"><button class="btn" id="scFlip" hidden>Switch camera</button><span class="sp"></span><button class="btn alarm" id="scGo">Start scan</button></div></div>`;
    document.body.appendChild(ov);
    const v = ov.querySelector('video'); let own = null, facing = 'user';
    if (R.stream) { v.srcObject = R.stream; v.play().catch(() => { }); }
    if (navigator.mediaDevices && navigator.mediaDevices.enumerateDevices) navigator.mediaDevices.enumerateDevices().then(d => { if (d.filter(x => x.kind === 'videoinput').length > 1) ov.querySelector('#scFlip').hidden = false; }).catch(() => { });
    ov.querySelector('#scFlip').onclick = async () => { try { facing = facing === 'user' ? 'environment' : 'user'; const st = await navigator.mediaDevices.getUserMedia({ video: { facingMode: facing, width: 320, height: 240 } }); if (own) own.getTracks().forEach(t => t.stop()); own = st; v.srcObject = st; v.play().catch(() => { }); } catch { toast('Could not switch camera', 'bad'); } };
    const done = ok => { if (own) own.getTracks().forEach(t => t.stop()); ov.remove(); R.scanning = null; resolve(ok); };
    const go = ov.querySelector('#scGo');
    go.onclick = async () => {
      go.disabled = true; const frames = []; const total = SCAN_STEPS.reduce((n, x) => n + x[2], 0); let el = 0;
      const cv = document.createElement('canvas'); cv.width = 240; cv.height = 180; const cx = cv.getContext('2d'); const lis = ov.querySelectorAll('.scsteps li');
      for (let si = 0; si < SCAN_STEPS.length; si++) { const [h, t, sec] = SCAN_STEPS[si]; lis.forEach((l, i) => l.className = i < si ? 'done' : i === si ? 'on' : ''); ov.querySelector('#scH').textContent = h; ov.querySelector('#scP').textContent = t;
        for (let i = 0; i < sec; i++) { await sleep(1000); el++; ov.querySelector('#scB').style.width = (el / total * 100) + '%'; try { if (v.readyState >= 2) { cx.drawImage(v, 0, 0, 240, 180); frames.push(cv.toDataURL('image/jpeg', .55)); } } catch { } } }
      lis.forEach(l => l.className = 'done'); ov.querySelector('#scH').textContent = 'Sending…'; ov.querySelector('#scP').textContent = `Uploading ${frames.length} frames to your proctor.`;
      try { const r = await api('POST', `/api/attempts/${R.aid}/roomscan`, { scanId, frames, facing }); if (r.deadline && R.deadline) R.deadline = r.deadline; R.scanDone = scanId; toast(r.extraSec ? `Room scan sent — ${r.extraSec} s added to your clock` : 'Room scan sent'); done(true); }
      catch (e) { ov.querySelector('#scH').textContent = 'Scan not accepted'; ov.querySelector('#scP').textContent = e.message; go.disabled = false; go.textContent = 'Scan again'; ov.querySelector('#scB').style.width = '0'; if (e.status === 409 && !/too short/i.test(e.message)) setTimeout(() => done(false), 2500); }
    };
  });
}

/* ---------------- anti-download guards for everyone except the admin ---------------- */
document.addEventListener('keydown', x => { if (!S.me || isAdmin()) return; const k = (x.key || '').toLowerCase(); if ((x.ctrlKey || x.metaKey) && (k === 's' || k === 'p')) { x.preventDefault(); x.stopPropagation(); secAttempt(k === 's' ? 'save' : 'print'); } }, true);
document.addEventListener('keyup', x => { if (S.me && !isAdmin() && x.key === 'PrintScreen') { secAttempt('screenshot'); try { navigator.clipboard.writeText(''); } catch { } } });
window.addEventListener('beforeprint', () => { if (S.me && !isAdmin()) secAttempt('print'); });
document.addEventListener('contextmenu', x => { if (!S.me || isAdmin()) return; if (x.target.closest('img,.feed,.gal,.player,.spot,.qbox,.scangrid')) { x.preventDefault(); if (!R.active) secAttempt('image'); } });
document.addEventListener('dragstart', x => { if (S.me && !isAdmin() && x.target.tagName === 'IMG') x.preventDefault(); });

/* ---------------- code editor behaviour ---------------- */
document.addEventListener('keydown', e => {
  const t = e.target; if (!t.dataset || !t.dataset.code) return;
  const v = t.value, a = t.selectionStart, b = t.selectionEnd;
  const put = (txt, from = a, to = b, caret) => { t.setRangeText(txt, from, to, 'end'); if (caret != null) t.selectionStart = t.selectionEnd = caret; t.dispatchEvent(new Event('input', { bubbles: true })); };
  if (e.key === 'Tab') { e.preventDefault(); if (e.shiftKey) { const ls = v.lastIndexOf('\n', a - 1) + 1; const m = v.slice(ls).match(/^ {1,4}/); if (m) put('', ls, ls + m[0].length, Math.max(ls, a - m[0].length)); } else put('    '); }
  else if (e.key === 'Enter') { e.preventDefault(); const ls = v.lastIndexOf('\n', a - 1) + 1; const line = v.slice(ls, a); let ind = (line.match(/^\s*/) || [''])[0]; if (/[:{\[(]\s*$/.test(line)) ind += '    '; const nx = v[a]; if (/[}\])]/.test(nx || '') && /[{\[(]\s*$/.test(line)) { const base = (line.match(/^\s*/) || [''])[0]; put('\n' + ind + '\n' + base, a, b, a + 1 + ind.length); } else put('\n' + ind); }
  else if (/[}\])]/.test(e.key) && a === b && !e.ctrlKey && !e.metaKey) { const ls = v.lastIndexOf('\n', a - 1) + 1; const before = v.slice(ls, a); if (/^ +$/.test(before) && before.length >= 4) { e.preventDefault(); put(e.key, a - 4, a); } }
}, true);
document.addEventListener('input', e => { const t = e.target; if (!t.dataset || !t.dataset.code) return; const g = $('#gut'); if (g) { const n = Math.max(18, t.value.split('\n').length + 2); if (g.textContent.split('\n').length !== n) g.textContent = Array.from({ length: n }, (_, i) => i + 1).join('\n'); } });
document.addEventListener('scroll', e => { const t = e.target; if (t && t.dataset && t.dataset.code) { const g = $('#gut'); if (g) g.scrollTop = t.scrollTop; } }, true);

/* room guards */
function goneAway() { if (!R.active || R.away) return; R.away = now(); R.lights.focus = 'b'; const q = $('#qbox'); if (q) q.classList.add('veiled'); }
function cameBack() { if (!R.active || !R.away) return; const secs = (now() - R.away) / 1000; R.away = 0; R.lights.focus = ''; const q = $('#qbox'); if (q) q.classList.remove('veiled'); registerSwitch(secs); }
document.addEventListener('visibilitychange', () => document.hidden ? goneAway() : cameBack());
window.addEventListener('blur', goneAway); window.addEventListener('focus', cameBack);
document.addEventListener('fullscreenchange', () => { if (!R.active || !R.rules || !R.rules.fullscreen || !R.fsOk) return; if (!document.fullscreenElement) { report('fs', 'Left full-screen mode'); const b = document.createElement('div'); b.className = 'block'; b.id = 'fsb'; b.innerHTML = '<h2>Return to full screen</h2><p>The exam is hidden until you go back. The clock is still running.</p><button class="btn alarm">Return to full screen</button>'; document.body.appendChild(b); b.querySelector('button').onclick = () => document.documentElement.requestFullscreen().catch(() => { }).finally(() => b.remove()); } else { const b = $('#fsb'); b && b.remove(); } });
['copy', 'cut', 'paste', 'drop'].forEach(ev => document.addEventListener(ev, x => { if (!R.active) return; x.preventDefault(); report('clip', ev[0].toUpperCase() + ev.slice(1) + ' blocked', false); toast(ev[0].toUpperCase() + ev.slice(1) + ' is disabled during the exam', 'bad'); }));
document.addEventListener('contextmenu', x => { if (R.active) x.preventDefault(); });
document.addEventListener('keydown', x => { if (!R.active) return; R.lastAct = now(); const k = (x.key || '').toLowerCase(); if (x.key === 'F12' || ((x.ctrlKey || x.metaKey) && x.shiftKey && ['i', 'j', 'c'].includes(k)) || ((x.ctrlKey || x.metaKey) && k === 'u')) { x.preventDefault(); report('devtools', 'Pressed ' + (x.key === 'F12' ? 'F12' : 'Ctrl+' + (x.shiftKey ? 'Shift+' : '') + x.key.toUpperCase()), false); return; } if ((x.ctrlKey || x.metaKey) && ['c', 'v', 'x', 'a'].includes(k) && x.target.tagName !== 'TEXTAREA') { x.preventDefault(); report('keys', 'Ctrl+' + x.key.toUpperCase() + ' blocked', false); } });
document.addEventListener('keyup', x => { if (R.active && x.key === 'PrintScreen') report('keys', 'Print Screen pressed', false); });
['mousemove', 'touchstart', 'click'].forEach(ev => document.addEventListener(ev, () => { if (R.active) R.lastAct = now(); }, { passive: true }));
window.addEventListener('beforeunload', x => { if (R.active) { x.preventDefault(); x.returnValue = ''; } });

/* ---------------- actions ---------------- */
function stopAll() { stopStream(); if (S.mode) { resetR(); S.mode = null; } }
async function refresh() { await loadData(); render(); }
const A = {
  close: () => closeModal(),
  fill: b => { const f = $('form[data-form=login]'); if (f.college) { f.college.value = b.dataset.c || ''; f.college.dispatchEvent(new Event('input', { bubbles: true })); } f.username.value = b.dataset.u; f.password.value = b.dataset.p; f.querySelector('button').focus(); },
  back: () => { S.step = 'cred'; S.err = ''; S.ticket = ''; S.enroll = null; render(); },
  logout: async () => { stopAll(); try { await api('POST', '/api/logout', {}); } catch { } S.me = null; S.real = null; S.mustChange = false; S.step = 'cred'; S.draft = null; render(); },
  logoutAll: () => confirmBox('Sign out everywhere?', 'Every session on every device ends, including this one.', 'Sign out everywhere', async () => { await api('POST', '/api/logout-all', {}); S.me = null; render(); }, true),
  go: b => { S.view = b.dataset.v; S.draft = null; render(); window.scrollTo(0, 0); api('POST', '/api/presence', { view: S.view }).catch(() => { }); },
  unimp: async () => { await api('POST', '/api/impersonate-stop', {}); await boot(); toast('Back in your own account'); },
  imp: async b => { try { await api('POST', '/api/impersonate/' + encodeURIComponent(b.dataset.id), {}); await boot(); toast('Read-only view opened'); } catch (e) { if (e.message !== 'Cancelled') toast(e.message, 'bad'); } },
  newExam: async () => { await ensureBank(); S.view = 'exams'; S.draft = newDraft(); render(); },
  editExam: async b => { await ensureBank(); const e = byE(b.dataset.id); S.draft = JSON.parse(JSON.stringify(e)); S.draft.startStr = localInput(e.start); S.draft.ipAllow = (e.ipAllow || []).join(', '); render(); },
  cloneExam: async b => { await ensureBank(); const e = byE(b.dataset.id); const d = JSON.parse(JSON.stringify(e)); d.id = null; d.title = e.title + ' (copy)'; d.questions.forEach(q => delete q.id); const t = new Date(now() + DAY); t.setMinutes(0, 0, 0); d.startStr = localInput(t.getTime()); d.ipAllow = (e.ipAllow || []).join(', '); S.draft = d; render(); },
  delExam: b => { const e = byE(b.dataset.id); confirmBox('Delete this exam?', e.title + ' and all its attempts and evidence will be removed permanently.', 'Delete exam', async () => { try { await api('POST', `/api/exams/${e.id}/delete`, {}); toast('Exam deleted'); refresh(); } catch (x) { if (x.message !== 'Cancelled') toast(x.message, 'bad'); } }, true); },
  exAnalytics: b => { S.af = { exam: b.dataset.id }; S.view = 'analytics'; render(); },
  cancelDraft: () => { S.draft = null; render(); },
  exf: b => { S.exf = b.dataset.v; render(); }, rf: b => { S.rf = b.dataset.v; render(); },
  genCode: () => { const a = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; const r = crypto.getRandomValues(new Uint8Array(8)); S.draft.accessCode = [...r].map(x => a[x % a.length]).join('').replace(/(.{4})/, '$1-'); render(); },
  addQ: async b => { await ensureBank(); const q = blankQ(b.dataset.t); const last = S.draft.questions[S.draft.questions.length - 1]; if (last && last.section) q.section = last.section; S.draft.questions.push(q); render(); setTimeout(() => { const c = document.querySelectorAll('.qcard'); const el = c[c.length - 1]; if (el) { el.scrollIntoView({ behavior: 'smooth', block: 'center' }); const t = el.querySelector('textarea'); t && t.focus({ preventScroll: true }); } }, 50); },
  dupQ: b => { const q = JSON.parse(JSON.stringify(S.draft.questions[+b.dataset.i])); delete q.id; S.draft.questions.splice(+b.dataset.i + 1, 0, q); render(); },
  addOpt: b => { const q = S.draft.questions[+b.dataset.i]; q.options.push(''); render(); },
  rmOpt: b => { const q = S.draft.questions[+b.dataset.i]; const j = +b.dataset.j; q.options.splice(j, 1); if (q.type === 'mcq') q.answer = Math.min(q.answer > j ? q.answer - 1 : q.answer === j ? 0 : q.answer, q.options.length - 1); else q.answers = (q.answers || []).filter(x => x !== j).map(x => x > j ? x - 1 : x); render(); },
  addTest: b => { S.draft.questions[+b.dataset.i].tests.push({ input: '', output: '', hidden: true }); render(); },
  rmTest: b => { S.draft.questions[+b.dataset.i].tests.splice(+b.dataset.j, 1); render(); },
  fillOut: async b => { const q = S.draft.questions[+b.dataset.i]; b.disabled = true; b.textContent = 'Running…'; try { const r = await api('POST', '/api/code/try', { lang: q.lang, code: q.model, timeLimit: q.timeLimit, tests: q.tests.map(t => ({ input: t.input, output: null })) }); if (!r.compile.ok) { modal(`<h2>Model solution did not compile</h2><pre class="out bad">${esc(r.compile.error)}</pre><div class="row"><span class="sp"></span><button class="btn pri" data-act="close">OK</button></div>`); render(); return; } r.results.forEach((x, j) => { if (x.status === 'ok' || x.status === 'wrong-answer') { q.tests[j].output = x.stdout.replace(/\s+$/, ''); q.tests[j]._res = 'ok'; } else q.tests[j]._res = x.status; }); toast('Expected outputs filled from the model solution'); } catch (e) { toast(e.message, 'bad'); } render(); },
  checkModel: async b => { const q = S.draft.questions[+b.dataset.i]; b.disabled = true; b.textContent = 'Running…'; try { const r = await api('POST', '/api/code/try', { lang: q.lang, code: q.model, timeLimit: q.timeLimit, tests: q.tests.map(t => ({ input: t.input, output: t.output })) }); if (!r.compile.ok) toast('Model solution did not compile', 'bad'); else { r.results.forEach((x, j) => q.tests[j]._res = x.ok ? 'ok' : x.status); toast(`Model solution passes ${r.passed} of ${r.total} tests`, r.passed === r.total ? '' : 'warn'); } } catch (e) { toast(e.message, 'bad'); } render(); },
  tpl: async b => { await ensureBank(); const t = b.dataset.t; const mx = JSON.parse(JSON.stringify(S.bank.mixed)).map(q => { delete q.id; return q; }); const bank = JSON.parse(JSON.stringify(S.bank.bank[S.draft.code] || [])).map(q => { delete q.id; return q; });
    const pick = t === 'objective' ? [...bank.filter(q => q.type === 'mcq').map(q => ({ ...q, section: 'Objective' })), ...mx.filter(q => ['msq', 'tf', 'num', 'fill'].includes(q.type)).map(q => ({ ...q, section: 'Objective' }))] : t === 'subjective' ? [...mx.filter(q => q.type === 'short'), ...bank.filter(q => q.type === 'short').map(q => ({ ...q, section: 'Part B — Subjective' }))] : t === 'code' ? mx.filter(q => q.type === 'code') : mx;
    const go = () => { S.draft.questions.push(...pick); toast(pick.length + ' questions added — edit anything you like'); render(); };
    if (S.draft.questions.length) confirmBox('Add template questions?', `${pick.length} questions will be added after your current ${S.draft.questions.length}.`, 'Add them', go); else go(); },
  bankQ: async () => { await ensureBank(); const q = (S.bank.bank[S.draft.code] || []).map(x => ({ ...JSON.parse(JSON.stringify(x)), id: undefined })); if (!q.length) { toast('No bank for this code yet', 'warn'); return; } S.draft.questions.push(...q); toast(q.length + ' questions imported'); render(); },
  rmQ: b => { S.draft.questions.splice(+b.dataset.i, 1); render(); },
  mvQ: b => { const i = +b.dataset.i, j = i + +b.dataset.d, q = S.draft.questions; if (j < 0 || j >= q.length) return; [q[i], q[j]] = [q[j], q[i]]; render(); },
  saveExam: async () => { const d = S.draft; const st = new Date(d.startStr).getTime(); try { await api('POST', '/api/exams', { ...d, start: st, ipAllow: d.ipAllow }); toast('Saved — ' + d.title + ' opens ' + rel(st)); S.draft = null; S.exf = 'all'; refresh(); } catch (e) { toast(e.message, 'bad'); } },
  addUser: () => modal(userForm()), editUser: b => modal(userForm(byU(b.dataset.id))),
  userMore: b => { const u = byU(b.dataset.id); modal(`<h2>${esc(u.name)}</h2><p class="mut">${esc(u.username)} · ${esc(u.role)}</p><div class="grid" style="gap:10px">${u.locked ? `<button class="btn" data-act="uAct" data-a="unlock" data-id="${u.id}">Unlock account</button>` : ''}<button class="btn" data-act="uAct" data-a="revoke" data-id="${u.id}">Sign out of all sessions</button><button class="btn" data-act="uAct" data-a="reset2fa" data-id="${u.id}">Reset authenticator (they enrol again)</button>${u.id !== S.me.id ? `<button class="btn ${u.active ? 'alarm' : 'pri'}" data-act="uAct" data-a="${u.active ? 'disable' : 'enable'}" data-id="${u.id}">${u.active ? 'Disable account' : 'Enable account'}</button>` : ''}<button class="btn ghost" data-act="close">Close</button></div>`); },
  uAct: async b => { const id = b.dataset.id, a = b.dataset.a; try { if (a === 'enable' || a === 'disable') await api('POST', `/api/users/${id}/active`, { active: a === 'enable' }); else await api('POST', `/api/users/${id}/${a}`, {}); closeModal(); toast('Done'); refresh(); } catch (e) { if (e.message !== 'Cancelled') toast(e.message, 'bad'); } },
  pmsg: b => { const id = b.dataset.id; S.back = S.spot && $('#spotBody') ? S.spot : null; S.spot = null; modal(`<h2>${id === '*' ? 'Message every candidate' : 'Message the candidate'}</h2><form data-form="pmsg" data-id="${esc(id)}" class="grid" style="gap:12px"><div class="row">${['Please keep your face in view.', 'Please stay on the exam window.', 'Please stop talking.', 'Your answers are saving fine — carry on.'].map(t => `<button type="button" class="btn sm" data-act="qtext" data-t="${esc(t)}">${esc(t)}</button>`).join('')}</div><textarea name="text" required maxlength="300"></textarea><div class="row"><span class="sp"></span><button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn pri">Send</button></div></form>`); },
  broadcast: () => A.pmsg({ dataset: { id: '*' } }),
  qtext: b => { $('#modal textarea').value = b.dataset.t; },
  pext: async b => { try { await api('POST', '/api/proctor', { id: b.dataset.id, cmd: 'extend', min: 5 }); toast('5 minutes added'); } catch (e) { toast(e.message, 'bad'); } },
  padmit: async b => { try { await api('POST', '/api/proctor', { id: b.dataset.id, cmd: 'admit' }); toast('Admitted'); } catch (e) { toast(e.message, 'bad'); } },
  preject: b => { const id = b.dataset.id; modal(`<h2>Refuse entry</h2><form data-form="preject" data-id="${esc(id)}" class="grid" style="gap:12px"><label class="f">Reason shown to the candidate<input name="text" value="The person on camera does not match the registered candidate." maxlength="300"></label><div class="row"><span class="sp"></span><button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn alarm">Refuse entry</button></div></form>`); },
  pterm: b => confirmBox('End this candidate’s exam?', 'Their answers so far are submitted and the attempt is marked as terminated.', 'End exam', async () => { try { await api('POST', '/api/proctor', { id: b.dataset.id, cmd: 'terminate', text: 'Integrity concern' }); S.live.delete(b.dataset.id); toast('Exam ended'); drawWall(); } catch (e) { toast(e.message, 'bad'); } }, true),
  openAttempt: async b => { try { const r = await api('GET', '/api/attempts/' + encodeURIComponent(b.dataset.id)); modal(S.me.role === 'student' ? studentDetail(r) : attemptDetail(r)); startPlayers(); } catch (e) { toast(e.message, 'bad'); } },
  dl: b => download(b.dataset.url, b.dataset.name),
  recode: async b => { try { await api('POST', `/api/attempts/${b.dataset.id}/recode`, {}); toast('Programs queued for re-evaluation'); closeModal(); setTimeout(refresh, 3000); } catch (e) { toast(e.message, 'bad'); } },
  montab: b => { S.monTab = b.dataset.v; render(); },
  playtoggle: b => { const pl = b.closest('.scancard').querySelector('.player'); if (pl.dataset.paused) { delete pl.dataset.paused; b.textContent = 'Pause'; } else { pl.dataset.paused = '1'; b.textContent = 'Play'; } },
  watch: async b => { const id = b.dataset.id; const c = S.live.get(id) || {}; try { await api('POST', '/api/proctor', { id, cmd: 'watch', on: true }); } catch (e) { toast(e.message, 'bad'); return; }
    modal(`<div class="row"><div><h2>${esc(c.name || 'Candidate')}</h2><p class="mut sm" style="margin:0">${esc(c.exam || '')} · live window — updates every second</p></div><span class="sp"></span><button class="btn ghost sm" data-act="close">Close</button></div><div id="spotBody">${''}</div>
    <div class="acts">${can('message') ? `<button class="btn sm" data-act="pmsg" data-id="${id}">Message</button>` : ''}${can('extend') ? `<button class="btn sm" data-act="pext" data-id="${id}">+5 min</button>` : ''}${can('roomscan') ? `<button class="btn sm" data-act="pscan" data-id="${id}">${icon('scan')}Scan room</button>` : ''}${can('terminate') ? `<button class="btn sm alarm" data-act="pterm" data-id="${id}">End this exam</button>` : ''}</div>`, 'wide');
    S.spot = id; drawSpot(); clearInterval(S.spotT); S.spotT = setInterval(() => { if (!S.spot) { clearInterval(S.spotT); return; } api('POST', '/api/proctor', { id: S.spot, cmd: 'watch', on: true }).catch(() => { }); }, 20000); },
  pscan: async b => { try { await api('POST', '/api/proctor', { id: b.dataset.id, cmd: 'roomscan' }); toast('Room scan requested — the candidate is guided through a 30-second scan, and the time is added back to their clock'); const o = S.live.get(b.dataset.id); if (o) o.scanPending = true; drawWall(); } catch (e) { toast(e.message, 'bad'); } },
  bell: async () => { try { const r = await api('GET', '/api/alerts'); S.alerts = r.alerts; } catch { } modal(`<div class="row"><h2>Security alerts</h2><span class="sp"></span><button class="btn ghost sm" data-act="close">Close</button></div><div class="alerts" style="max-height:60vh">${S.alerts.map(a => `<div class="al ${a.seen ? '' : 'new'}"><span class="chip ${a.sev === 'high' ? 'bad' : 'warn'}">${esc(a.kind === 'download' ? 'Download / save attempt' : a.kind === 'denied' ? 'Permission denied' : a.kind === 'perms' ? 'Permissions changed' : a.kind)}</span><span>${esc(a.text)}</span><span class="t">${fmtD(a.t)}</span><span class="sm mut">${esc(a.actor)} · ${esc(a.ip)}</span></div>`).join('') || '<p class="mut">No alerts yet. Attempts to download, print or save without permission show up here instantly.</p>'}</div>`); S.unseen = 0; bellUpdate(); api('POST', '/api/alerts/seen', {}).catch(() => { }); },
  more: () => { const nav = navFor(); modal(`<div class="row"><div><h2>${esc(S.me.name)}</h2><p class="mut sm" style="margin:0">${esc(S.me.role)}${S.me.year ? ' · Year ' + S.me.year : ''}</p></div><span class="sp"></span><button class="btn ghost sm" data-act="close">Close</button></div><div class="sheetnav">${nav.map(([k, l]) => `<a href="#" data-act="gom" data-v="${k}" class="${S.view === k ? 'on' : ''}">${icon(k)}<span>${l}</span></a>`).join('')}</div><button class="btn alarm" data-act="logout">Sign out</button>`, 'sheet'); },
  gom: b => { closeModal(); A.go(b); },
  hand: () => modal(`<h2>Ask your proctor</h2><p class="mut">Your proctor sees this straight away. The clock keeps running.</p><form data-form="hand" class="grid" style="gap:12px"><input name="text" maxlength="200" placeholder="Optional: what do you need?"><div class="row"><span class="sp"></span><button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn pri">Send</button></div></form>`),
  togglePal: () => document.body.classList.toggle('palopen'),
  shareScreen: () => shareScreen(),
  permReset: b => { delete S.permEdit.users[b.dataset.u][b.dataset.k]; $('#permBox').innerHTML = permHtml(); },
  savePerms: async () => { try { await api('POST', '/api/perms', { defaults: S.permEdit.defaults }); for (const e of S.permData.examiners) { const o = S.permEdit.users[e.id] || {}; if (JSON.stringify(o) !== JSON.stringify(e.overrides || {})) await api('POST', `/api/users/${e.id}/perms`, { overrides: o }); } toast('Permissions saved — they apply immediately'); render(); } catch (e) { if (e.message !== 'Cancelled') toast(e.message, 'bad'); } },
  runCol: async () => { S.colEx = $('#colEx').value; try { const r = await api('GET', `/api/exams/${encodeURIComponent(S.colEx)}/collusion`); S.colOut = r.pairs.length ? `<div class="card scroll"><table class="stack"><thead><tr><th>Pair</th><th class="r">Suspicion</th><th>Same wrong MCQs</th><th>Written overlap</th><th>Submitted apart</th><th></th></tr></thead><tbody>${r.pairs.map(p => `<tr><td><b>${esc(p.an)}</b><br><b>${esc(p.bn)}</b></td><td class="r"><span class="chip ${p.score >= 60 ? 'bad' : 'warn'}">${p.score}</span></td><td>${p.sameWrong} of ${Math.min(p.wrongA, p.wrongB)} wrong<div class="sm mut">${p.sameAll}/${p.both} identical overall</div></td><td>${p.text}%${p.txtQ ? `<div class="sm mut">${esc(p.txtQ)}</div>` : ''}</td><td class="nw">${p.gapSec < 120 ? '<b>' + p.gapSec + ' s</b>' : Math.round(p.gapSec / 60) + ' min'}</td><td><div class="row"><button class="btn sm" data-act="openAttempt" data-id="${p.a}">First</button><button class="btn sm" data-act="openAttempt" data-id="${p.b}">Second</button></div></td></tr>`).join('')}</tbody></table></div>` : '<div class="card"><p>No suspicious pairs found in this exam.</p></div>'; render(); } catch (e) { toast(e.message, 'bad'); } },
  verifyAudit: async () => { try { const r = await api('GET', '/api/audit/verify'); $('#audRes').innerHTML = `<div class="seal ${r.ok ? 'ok' : 'bad'}"><b>${r.ok ? 'Chain intact' : 'Chain broken'}</b><span>${r.ok ? `All ${r.count} entries match their signatures — nothing has been edited or removed.` : `Entry #${r.brokenAt} (${fmtD(r.t)}) does not match. The log was altered at or after that point.`}</span></div>`; } catch (e) { toast(e.message, 'bad'); } },
  startExam: b => { const e = byE(b.dataset.id); resetR(); R.examId = e.id; R.step = 'devices'; S.mode = 'check'; render(); window.scrollTo(0, 0); },
  leaveCheck: () => { resetR(); S.mode = null; render(); },
  runCheck: () => runCheck(),
  recal: async () => { R.ck.face = 'run'; R.ckm.face = 'Look at the camera and keep still…'; render(); await calibrate(); },
  micTest: () => micTest(),
  spkTest: () => spkTest(),
  beepAns: b => { const ok = +b.dataset.n === R.beeps; R.spk = null; R.ck.spk = ok ? 'ok' : 'bad'; R.ckm.spk = ok ? `You heard ${R.beeps} beeps — speakers work` : 'Not quite. Turn the volume up and play the sound again.'; render(); },
  toPractice: () => { R.step = 'practice'; render(); window.scrollTo(0, 0); },
  toRules: () => { R.step = 'rules'; R.readUntil = now() + 10000; R.acks = R.acks || {}; render(); window.scrollTo(0, 0); },
  pracStart: () => pracStart(),
  pracPick: b => { const P = R.pr; P.answers[P.qs[P.i].id] = +b.dataset.o; render(); },
  pracNav: b => { const P = R.pr; P.i = Math.max(0, Math.min(P.qs.length - 1, P.i + +b.dataset.d)); render(); },
  pracDone: () => pracDone(),
  checkin: () => checkin(),
  pick: b => { const q = R.paper[R.i]; R.answers[q.id] = +b.dataset.o; renderQ(); saveAnswer(q.id); },
  clearAns: () => { const q = R.paper[R.i]; delete R.answers[q.id]; renderQ(); saveAnswer(q.id); },
  flag: () => { const q = R.paper[R.i]; R.flags[q.id] = !R.flags[q.id]; renderQ(); api('POST', `/api/attempts/${R.aid}/flag`, { qid: q.id, on: R.flags[q.id] }).catch(() => { }); },
  qnav: b => { commitText(); R.i = Math.max(0, Math.min(R.paper.length - 1, R.i + +b.dataset.d)); R.qStart = now(); R.runOut = null; renderQ(); },
  pickm: b => { const q = R.paper[R.i]; const sel = new Set(R.answers[q.id] || []); const o = +b.dataset.o; if (sel.has(o)) sel.delete(o); else sel.add(o); R.answers[q.id] = [...sel].sort(); if (!sel.size) delete R.answers[q.id]; renderQ(); R.pending.set(q.id, { qid: q.id, value: R.answers[q.id] ? R.answers[q.id] : [], ms: now() - R.qStart }); R.qStart = now(); flushAnswers(); },
  ioTab: b => { const c = $('#custIn'); if (c) R.cust = c.value; commitText(); R.io = b.dataset.v; renderQ(); },
  codeReset: () => { const q = R.paper[R.i]; confirmBox('Reset your code?', 'Your code for this question goes back to the starter code.', 'Reset', () => { R.answers[q.id] = q.starter || ''; renderQ(); saveAnswer(q.id); }, true); },
  codeRun: async b => { const q = R.paper[R.i]; const ta = $('#sa'); if (!ta) return; R.answers[q.id] = ta.value; const c = $('#custIn'); if (c) R.cust = c.value; const custom = R.io === 'custom' ? (R.cust || '') : null;
    b.disabled = true; b.textContent = 'Running…'; $('#runout').innerHTML = '<div class="rhead"><i class="spin sm"></i> Compiling and running…</div>';
    try { const r = await api('POST', `/api/attempts/${R.aid}/run`, { qid: q.id, code: ta.value, custom: custom ?? undefined }); R.runOut = { qid: q.id, html: runHtml(r) }; const o = $('#runout'); if (o) o.innerHTML = R.runOut.html; const rl = $('#runsLeft'); if (rl) rl.textContent = r.runsLeft + ' runs left'; }
    catch (e) { const o = $('#runout'); if (o) o.innerHTML = `<div class="rhead bad">${esc(e.message)}</div>`; if (e.data && e.data.state) applyState(e.data.state); }
    const bb = document.querySelector('[data-act=codeRun]'); if (bb) { bb.disabled = false; bb.textContent = '▶ Run'; } },
  qgo: b => { commitText(); R.i = +b.dataset.i; R.qStart = now(); document.body.classList.remove('palopen'); renderQ(); },
  submitAsk: () => { commitText(); const un = R.paper.filter(q => !answered(q)).length, fl = Object.values(R.flags).filter(Boolean).length; confirmBox('Submit your exam?', (un ? un + ' question' + (un > 1 ? 's are' : ' is') + ' unanswered. ' : 'All questions answered. ') + (fl ? fl + ' flagged for review. ' : '') + 'You cannot change answers after submitting.', 'Submit now', () => submit(false)); },
};
let textT = 0;
function commitText() { const ta = $('#sa'); if (!ta || !R.active) return; clearTimeout(textT); const qid = ta.dataset.ans; if (R.answers[qid] !== ta.value || R.pending.has(qid)) { R.answers[qid] = ta.value; saveAnswer(qid); } }
async function ensureBank() { if (!S.bank) try { S.bank = await api('GET', '/api/bank'); } catch { S.bank = { subjects: [], bank: {} }; } }
async function afterLogin(r) { CSRF = r.csrf; S.err = ''; S.step = 'cred'; S.ticket = ''; S.enroll = null; await boot(); }
const F = {
  login: async f => { try { const col = f.college ? f.college.value.trim().toUpperCase() : ''; const r = await api('POST', '/api/login', { college: col, username: f.username.value, password: f.password.value }); try { if (col) localStorage.setItem('px.college', col); } catch { } S.ticket = r.ticket; S.step = r.next; S.enroll = r.next === 'enroll' ? { secret: r.secret, uri: r.uri } : null; S.err = ''; render(); demoTick(); } catch (e) { S.err = e.message; render(); } },
  totp: async f => { try { await afterLogin(await api('POST', '/api/login/totp', { ticket: S.ticket, code: f.code.value })); } catch (e) { S.err = e.message; if (/Start again|expired/.test(e.message)) S.step = 'cred'; render(); } },
  enroll: async f => { try { await afterLogin(await api('POST', '/api/login/enroll', { ticket: S.ticket, code: f.code.value })); } catch (e) { S.err = e.message; if (/Start again|expired/.test(e.message)) S.step = 'cred'; render(); } },
  pw: async f => { if (f.nw.value !== f.nw2.value) { toast('The two new passwords differ', 'bad'); return; } try { await api('POST', '/api/password', { old: f.old.value, new: f.nw.value }); toast('Password updated'); f.reset(); if (S.mustChange) { S.mustChange = false; await boot(); } } catch (e) { toast(e.message, 'bad'); } },
  user: async f => { const b = { id: f.id.value || undefined, name: f.name.value, username: f.username.value, role: f.role.value, year: +f.year.value, sem: +f.sem.value, dept: f.dept.value, extra: +f.extra.value }; if (f.password.value) b.password = f.password.value; try { await api('POST', '/api/users', b); closeModal(); toast(b.id ? 'Account updated' : 'Account created — share the temporary password privately'); refresh(); } catch (e) { toast(e.message, 'bad'); } },
  pmsg: async f => { try { const r = await api('POST', '/api/proctor', { id: f.dataset.id, cmd: 'msg', text: f.text.value }); closeModal(); toast(f.dataset.id === '*' ? `Sent to ${r.n} candidate(s)` : 'Message sent'); if (S.back) { const id = S.back; S.back = null; A.watch({ dataset: { id } }); } } catch (e) { toast(e.message, 'bad'); } },
  preject: async f => { try { await api('POST', '/api/proctor', { id: f.dataset.id, cmd: 'reject', text: f.text.value }); S.live.delete(f.dataset.id); closeModal(); toast('Entry refused'); drawWall(); } catch (e) { toast(e.message, 'bad'); } },
  grade: async f => { const id = f.dataset.id; const grades = {}; for (const el of f.querySelectorAll('[name^=g_]')) grades[el.name.slice(2)] = +el.value; const verdict = (f.querySelector('[name=verdict]:checked') || {}).value || 'cleared'; try { await api('POST', `/api/attempts/${id}/review`, { grades, verdict, note: f.note.value }); closeModal(); toast('Review saved and certificate re-signed'); refresh(); } catch (e) { toast(e.message, 'bad'); } },
  hand: async f => { try { await api('POST', `/api/attempts/${R.aid}/hand`, { text: f.text.value }); closeModal(); toast('Your proctor has been told'); } catch (e) { toast(e.message, 'bad'); } },
  verify: async f => { const out = $('#vres'); try { const r = await api('GET', '/api/verify?code=' + encodeURIComponent(f.code.value), null, { quiet: true }); out.innerHTML = r.valid ? `<div class="seal ok"><b>Genuine</b><span>${esc(r.name)} · ${esc(r.exam)}<br>${r.score} / ${r.max} (${r.pct}%) · ${fmtDay(r.date)} · ${esc(r.status)} · verdict: ${esc(r.verdict)}</span></div>` : r.tampered ? '<div class="seal bad"><b>Altered</b><span>This record exists but its contents no longer match the signature.</span></div>' : '<div class="seal bad"><b>Not found</b><span>No result carries this code. Check for typos.</span></div>'; } catch (e) { out.innerHTML = `<p class="err">${esc(e.message)}</p>`; } },
};
document.addEventListener('click', e => { const ov = e.target.dataset && e.target.dataset.ov; if (ov && !R.active) { closeModal(); return; } const b = e.target.closest('[data-act]'); if (!b) return; const f = A[b.dataset.act]; if (f) { e.preventDefault(); f(b, e); } });
document.addEventListener('submit', e => { const f = e.target; const h = F[f.dataset.form]; if (h) { e.preventDefault(); h(f); } });
document.addEventListener('input', e => { const t = e.target;
  if (t.dataset.k && !['checkbox', 'radio'].includes(t.type) && t.tagName !== 'SELECT') setDraft(t);
  if (t.dataset.uf) { S.uf = t.value; const pos = t.selectionStart; render(); const n = $('[data-uf]'); if (n) { n.focus(); try { n.setSelectionRange(pos, pos); } catch { } } }
  if (t.dataset.ans && R.active) { if (e.inputType === 'insertFromPaste' || e.inputType === 'insertFromDrop') return; R.answers[t.dataset.ans] = t.value; R.lastAct = now(); const w = $('#wc'); if (w && !t.dataset.code) w.textContent = t.value.trim().split(/\s+/).filter(Boolean).length + ' words'; clearTimeout(textT); textT = setTimeout(() => saveAnswer(t.dataset.ans), 1200); } });
document.addEventListener('change', e => { const t = e.target; if (t.dataset.k && (['checkbox', 'radio'].includes(t.type) || t.tagName === 'SELECT')) setDraft(t); if (t.dataset.af) { S.af[t.dataset.af] = t.value; render(); } if (t.id === 'agree') R.agree = t.checked; if (t.dataset.ack) { R.acks = R.acks || {}; R.acks[t.dataset.ack] = t.checked; updStart(); } if (t.id === 'acode') R.code = t.value;
  if (t.dataset.pd) { S.permEdit.defaults[t.dataset.pd] = t.checked; $('#permBox').innerHTML = permHtml(); }
  if (t.dataset.pu) { const u = S.permEdit.users[t.dataset.pu] = S.permEdit.users[t.dataset.pu] || {}; if (t.checked === S.permEdit.defaults[t.dataset.pk]) delete u[t.dataset.pk]; else u[t.dataset.pk] = t.checked; $('#permBox').innerHTML = permHtml(); }
  if (t.dataset.pr) { const l = S.draft.proctors = S.draft.proctors || []; if (t.checked) l.push(t.dataset.pr); else S.draft.proctors = l.filter(x => x !== t.dataset.pr); } });
document.addEventListener('keydown', e => { if (S.mode === 'check' && R.step === 'practice' && R.pr && !R.pr.result && !$('#modal').innerHTML && /^[a-d]$/i.test(e.key)) A.pracPick({ dataset: { o: e.key.toLowerCase().charCodeAt(0) - 97 } });
  if (e.key === 'Escape' && $('#modal').innerHTML && !R.active) closeModal(); if (R.active && !$('#modal').innerHTML && !['TEXTAREA', 'INPUT'].includes(e.target.tagName)) { if (e.key === 'ArrowRight') A.qnav({ dataset: { d: 1 } }); if (e.key === 'ArrowLeft') A.qnav({ dataset: { d: -1 } }); const q = R.paper && R.paper[R.i]; if (q && q.type === 'mcq' && /^[a-f1-6]$/i.test(e.key)) { const k = isNaN(+e.key) ? e.key.toLowerCase().charCodeAt(0) - 97 : +e.key - 1; if (q.options[k]) A.pick({ dataset: { o: q.options[k].i } }); } } });
window.addEventListener('hashchange', () => { if (!S.mode) render(); });
setInterval(() => { if (S.mode === 'check') { updStart(); const P = R.pr; if (P && !P.result && R.step === 'practice') { const el = $('#ptmr'); const left = P.end - now(); if (el) el.textContent = clock(left / 1000); if (left <= 0) pracDone(); } } demoTick(); document.querySelectorAll('[data-cd]').forEach(el => el.textContent = rel(+el.dataset.cd)); if (R.meterSel && S.mode === 'check') { const m = $(R.meterSel); if (m) m.style.width = Math.min(100, rms() * 600) + '%'; } }, 1000);
setInterval(() => { if (S.me && !S.mode && !document.hidden) api('POST', '/api/presence', { view: S.view }).catch(() => { }); }, 20000);
/* while programs are being evaluated, refresh the student's results by themselves */
setInterval(async () => { if (S.me && S.me.role === 'student' && !S.mode && ['results', 'home'].includes(S.view) && !$('#modal').innerHTML && D.attempts.some(a => a.pending && /program/i.test(a.pendingWhy || ''))) { await loadData().catch(() => { }); render(); } }, 4000);

/* ---------------- multi-college: platform console, college profile, question bank, outcome analytics ---------------- */
Object.assign(IC, { colleges: 'M3 21h18M5 21V10l7-6 7 6v11M9 21v-6h6v6M9.5 11h.01M14.5 11h.01', bank: 'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6', college: 'M12 3l10 5-10 5L2 8zM6 10.5V16c1.8 1.6 3.8 2.5 6 2.5s4.2-.9 6-2.5v-5.5M22 8v6', upload: 'M12 16V4M7 9l5-5 5 5M4 20h16' });
const BLOOM = [['L1', 'Remember'], ['L2', 'Understand'], ['L3', 'Apply'], ['L4', 'Analyse'], ['L5', 'Evaluate'], ['L6', 'Create']];
const BCOL = { L1: '#8fc3d1', L2: '#4f8fa3', L3: '#0a7a6a', L4: '#c08a12', L5: '#d0457b', L6: '#ff2e7e' };
const DIFFS = ['Easy', 'Medium', 'Hard'];
const COL = () => S.college || null;
const brandMark = s => COL() && COL().logo ? `<img class="clogo" src="${esc(COL().logo)}" width="${s}" height="${s}" alt="">` : logo(s);
const brandName = () => COL() ? (COL().short || COL().name) : S.cfg.org;
const bloomChip = b => b ? `<span class="bl" style="--b:${BCOL[b] || '#888'}" title="${esc((BLOOM.find(x => x[0] === b) || [])[1] || '')}">${esc(b)}</span>` : '<span class="mut sm">—</span>';
const aqsOf = a => { const e = byE(a.examId) || { questions: [] }; return (a.order || []).map(id => (a.qs && a.qs[id]) || e.questions.find(q => q.id === id)).filter(Boolean); };
function fileB64(file) { return new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(String(r.result).split(',')[1] || ''); r.onerror = () => no(new Error('Could not read the file.')); r.readAsDataURL(file); }); }
function genPw() { const a = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'; const r = crypto.getRandomValues(new Uint32Array(12)); return [...r].map(x => a[x % a.length]).join('') + '#7'; }
async function logoFromFile(file) {
  if (!/^image\/(png|jpeg)$/.test(file.type)) throw new Error('Choose a PNG or JPG image.');
  const url = URL.createObjectURL(file); try {
    const img = await new Promise((ok, no) => { const i = new Image(); i.onload = () => ok(i); i.onerror = () => no(new Error('That image could not be opened.')); i.src = url; });
    const k = Math.min(1, 256 / Math.max(img.width, img.height)); const c = document.createElement('canvas'); c.width = Math.max(1, Math.round(img.width * k)); c.height = Math.max(1, Math.round(img.height * k));
    c.getContext('2d').drawImage(img, 0, 0, c.width, c.height); let d = c.toDataURL('image/png'); if (d.length > 380e3) d = c.toDataURL('image/jpeg', .86); return d;
  } finally { URL.revokeObjectURL(url); }
}

/* ---------- platform console (super admin) ---------- */
function vColleges() {
  const P = D.platform || { colleges: [], totals: {} }; const t = P.totals || {}; const q = (S.cq || '').toLowerCase();
  const list = P.colleges.filter(c => !q || [c.name, c.code, c.city, c.state, c.contactPerson].join(' ').toLowerCase().includes(q));
  return head('Colleges', 'Each college has its own accounts, exams, question bank and results. Open one to manage it with full admin rights.', `<button class="btn pri" data-act="colNew">${icon('colleges')}Add college</button>`) +
    `<div class="grid g4">${kpi('Colleges', `${t.active ?? 0}<small> / ${t.colleges ?? 0} active</small>`)}${kpi('Students', t.students ?? 0)}${kpi('Examiners', t.examiners ?? 0)}${kpi('Exams', t.exams ?? 0)}${kpi('Sitting now', t.live ?? 0, t.live ? 'ok' : '')}${kpi('Bank questions', t.bank ?? 0)}</div>
  <div class="row"><input data-cq placeholder="Search by name, code, city or contact" value="${esc(S.cq || '')}" style="max-width:380px" aria-label="Search colleges"><span class="sp"></span><span class="sm mut">${list.length} shown</span></div>
  <div class="colgrid">${list.map(colCard).join('') || '<div class="card"><p class="mut">No colleges yet. Add the first one — you will set its admin account at the same time.</p></div>'}</div>`;
}
function colCard(c) {
  const s = c.stats || {}; const link = location.origin + '/?college=' + encodeURIComponent(c.code);
  return `<article class="card colcard ${c.status === 'suspended' ? 'sus' : ''}" style="--cc:${esc(c.color || '#0a5d73')}">
  <div class="row" style="flex-wrap:nowrap">${c.logo ? `<img class="clogo lg" src="${esc(c.logo)}" alt="">` : `<span class="clogo lg ph">${esc(c.code.slice(0, 3))}</span>`}<div style="flex:1"><b class="disp" style="font-size:18px">${esc(c.name)}</b><div class="sm mut">${esc([c.code, c.city, c.state].filter(Boolean).join(' · '))}</div></div>${c.status === 'suspended' ? '<span class="chip bad">Suspended</span>' : s.live ? `<span class="chip live"><span class="dot"></span>${s.live} sitting</span>` : '<span class="chip ok">Active</span>'}</div>
  <div class="colstats">${[['Students', (s.students ?? 0) + (c.maxStudents ? ' / ' + c.maxStudents : '')], ['Examiners', s.examiners ?? 0], ['Exams', s.exams ?? 0], ['Bank', s.bank ?? 0], ['Average', s.attempts ? s.avg + '%' : '—'], ['Online', s.online ?? 0]].map(([l, v]) => `<div><span>${l}</span><b>${v}</b></div>`).join('')}</div>
  <div class="sm"><span class="mut">Contact:</span> ${esc(c.contactPerson || '—')}${c.contactDesignation ? ', ' + esc(c.contactDesignation) : ''}${c.contactPhone ? ' · ' + esc(c.contactPhone) : ''}<br><span class="mut">Admins:</span> ${(c.admins || []).map(a => esc(a.name) + ' <span class="mut">(' + esc(a.username) + ')</span>').join(', ') || '<span class="mut">none</span>'}</div>
  <div class="row"><button class="btn sm pri" data-act="colEnter" data-id="${c.id}">Manage</button><button class="btn sm" data-act="colEdit" data-id="${c.id}">Edit details</button><button class="btn sm ghost" data-act="copy" data-t="${esc(link)}" title="${esc(link)}">Copy sign-in link</button></div></article>`;
}
function colForm(c, mode) {
  const isNew = !c; c = c || { country: 'India', status: 'active', type: 'Engineering' }; S.clogo = c.logo || '';
  const sup = S.me.role === 'super'; const owner = sup || S.acting;
  const f = (n, l, x = '', t = 'text') => `<label class="f">${l}<input name="${n}" type="${t}" value="${esc(c[n] ?? '')}" ${x}></label>`;
  const types = ['Engineering', 'Arts, Science & Commerce', 'Management', 'Pharmacy', 'Medical', 'Law', 'Polytechnic', 'School', 'University', 'Other'];
  return `<div class="row"><div><h2>${isNew ? 'Add a college' : 'Edit ' + esc(c.name)}</h2><p class="sm mut" style="margin:0">Fields marked * are required. The logo and details appear on the sign-in page, question-bank templates and reports.</p></div><span class="sp"></span><button class="btn ghost sm" data-act="close">Close</button></div>
  <form data-form="college" data-id="${esc(c.id || '')}" data-mode="${mode || (sup ? 'platform' : 'self')}" class="grid" style="gap:16px">
  <fieldset class="fs"><legend>Identity</legend><div class="grid g3">${f('name', 'College name *', `required maxlength="120" ${owner ? '' : 'readonly'}`)}${f('short', 'Short name', 'maxlength="30" placeholder="e.g. SIT"')}${f('code', 'College code * — typed at sign-in', `required maxlength="12" pattern="[A-Za-z0-9][A-Za-z0-9\\-]{1,11}" autocapitalize="characters" ${sup ? '' : 'readonly'}`)}
   <label class="f">Type<select name="type">${types.map(x => `<option ${c.type === x ? 'selected' : ''}>${x}</option>`).join('')}</select></label>${f('affiliation', 'Affiliated university / board')}${f('established', 'Established (year)', 'inputmode="numeric" maxlength="4" placeholder="1998"')}${f('accreditation', 'Accreditation', 'placeholder="NAAC A+, NBA"')}${f('aisheCode', 'AISHE / college ID')}${f('principal', 'Principal / Director')}</div></fieldset>
  <fieldset class="fs"><legend>Address</legend><div class="grid g3">${f('address', 'Street address', 'maxlength="300"')}${f('city', 'City')}${f('state', 'State')}${f('country', 'Country')}${f('pincode', 'PIN code', 'inputmode="numeric" maxlength="10"')}</div></fieldset>
  <fieldset class="fs"><legend>Contact</legend><div class="grid g3">${f('website', 'Website', 'placeholder="https://"', 'url')}${f('email', 'Official email' + (sup ? ' *' : ''), sup ? 'required' : '', 'email')}${f('phone', 'Office phone', '', 'tel')}${f('contactPerson', 'Contact person' + (sup ? ' *' : ''), sup ? 'required' : '')}${f('contactDesignation', 'Designation', 'placeholder="Controller of Examinations"')}${f('contactPhone', 'Contact mobile' + (sup ? ' *' : ''), sup ? 'required' : '', 'tel')}${f('contactEmail', 'Contact email' + (sup ? ' *' : ''), sup ? 'required' : '', 'email')}</div></fieldset>
  <fieldset class="fs"><legend>Branding</legend><div class="grid g3"><div class="f"><span>Logo (PNG or JPG, resized to 256 px)</span><div class="row"><span id="logoPrev">${logoPrev()}</span><label class="btn sm">${icon('upload')}Choose<input type="file" accept="image/png,image/jpeg" data-logo hidden></label><button type="button" class="btn sm ghost" data-act="logoClear">Remove</button></div></div><label class="f">Brand colour<input name="color" type="color" value="${esc(c.color || '#0a5d73')}" style="padding:4px;height:44px"></label>${f('tagline', 'Tagline', 'maxlength="140"')}</div>
   <label class="f">Departments (comma separated)<input name="departments" value="${esc((c.departments || []).join(', '))}" placeholder="CSE, IT, ENTC, Mechanical"></label></fieldset>
  ${owner ? `<fieldset class="fs"><legend>Plan and status (platform administrator only)</legend><div class="grid g3">${f('maxStudents', 'Student limit (0 = unlimited)', 'min="0"', 'number')}<label class="f">Status<select name="status"><option value="active" ${c.status !== 'suspended' ? 'selected' : ''}>Active</option><option value="suspended" ${c.status === 'suspended' ? 'selected' : ''}>Suspended — nobody here can sign in</option></select></label>${f('notes', 'Private notes', 'maxlength="1000"')}</div></fieldset>` : ''}
  ${sup ? `<fieldset class="fs"><legend>${isNew ? 'First college admin *' : 'Add another college admin (optional)'}</legend><div class="grid g3"><label class="f">Full name<input name="adminName" ${isNew ? 'required' : ''} maxlength="80"></label><label class="f">Username<input name="adminUsername" ${isNew ? 'required' : ''} maxlength="32" pattern="[a-z0-9._\\-]{3,32}" autocapitalize="none" placeholder="e.g. coe.admin"></label><label class="f">Email<input name="adminEmail" type="email"></label><label class="f">Mobile<input name="adminPhone" type="tel"></label><label class="f">Temporary password<span class="row" style="flex-wrap:nowrap"><input name="adminPassword" ${isNew ? 'required' : ''} minlength="10" autocomplete="new-password"><button type="button" class="btn sm" data-act="genPw">Generate</button></span></label></div><p class="sm mut" style="margin:0">They sign in with the college code, this username and password, then choose their own password and set up two-factor sign-in.</p></fieldset>` : ''}
  <div class="row"><span class="sp"></span><button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn pri">${isNew ? 'Create college' : 'Save changes'}</button></div></form>`;
}
const logoPrev = () => S.clogo ? `<img class="clogo lg" src="${esc(S.clogo)}" alt="Logo preview">` : '<span class="clogo lg ph">Logo</span>';

/* ---------- college profile (college admin) ---------- */
function vCollege() {
  after.push(async () => { try { const r = await api('GET', '/api/college'); S.cprof = r.college; const b = $('#cprof'); if (b) b.innerHTML = cprofHtml(); } catch (e) { toast(e.message, 'bad'); } });
  return head('College profile', 'Your college’s details, branding and sign-in link. They appear on the sign-in page, question-bank templates and reports.', `<button class="btn pri" data-act="cprofEdit">Edit profile</button>`) + `<div id="cprof">${S.cprof ? cprofHtml() : '<div class="card"><i class="spin"></i></div>'}</div>`;
}
function cprofHtml() {
  const c = S.cprof; if (!c) return ''; const s = c.stats || {}; const link = location.origin + '/?college=' + encodeURIComponent(c.code);
  const line = (l, v) => v ? `<div><span class="sm mut">${l}</span><div>${esc(v)}</div></div>` : '';
  return `<div class="grid g2"><div class="card grid" style="gap:14px;--cc:${esc(c.color || '#0a5d73')}"><div class="row" style="flex-wrap:nowrap">${c.logo ? `<img class="clogo xl" src="${esc(c.logo)}" alt="">` : `<span class="clogo xl ph">${esc(c.code)}</span>`}<div><h2>${esc(c.name)}</h2><p class="mut" style="margin:0">${esc(c.tagline || [c.type, c.affiliation].filter(Boolean).join(' · '))}</p></div></div>
   <div class="grid g2" style="gap:12px">${line('College code', c.code)}${line('Type', c.type)}${line('Affiliation', c.affiliation)}${line('Established', c.established)}${line('Accreditation', c.accreditation)}${line('Principal / Director', c.principal)}${line('Address', [c.address, c.city, c.state, c.pincode, c.country].filter(Boolean).join(', '))}${line('Website', c.website)}${line('Email', c.email)}${line('Phone', c.phone)}${line('Contact', [c.contactPerson, c.contactDesignation].filter(Boolean).join(', '))}${line('Contact mobile / email', [c.contactPhone, c.contactEmail].filter(Boolean).join(' · '))}${line('Departments', (c.departments || []).join(', '))}</div></div>
  <div class="grid" style="gap:16px"><div class="card grid" style="gap:10px"><h3>Sign-in link for your students and staff</h3><div class="code" style="font-size:15px;word-break:break-all">${esc(link)}</div><div class="row"><button class="btn sm pri" data-act="copy" data-t="${esc(link)}">Copy link</button><span class="sm mut">Opens a sign-in page with your logo and the college code filled in.</span></div></div>
   <div class="grid g3">${kpi('Students', (s.students ?? 0) + (c.maxStudents ? ' / ' + c.maxStudents : ''))}${kpi('Examiners', s.examiners ?? 0)}${kpi('Admins', s.admins ?? 0)}${kpi('Exams', s.exams ?? 0)}${kpi('Bank questions', s.bank ?? 0)}${kpi('Signed in now', s.online ?? 0)}</div></div></div>`;
}

/* ---------- question bank ---------- */
async function loadBank(sub) {
  S.qb = S.qb || { subject: '', f: {}, sel: new Set() };
  if (sub !== undefined) S.qb.subject = sub;
  try { const r = await api('GET', '/api/qbank' + (S.qb.subject ? '?subject=' + encodeURIComponent(S.qb.subject) : '')); Object.assign(S.qb, r); if (!S.qb.subject && r.subjects.length) { S.qb.subject = (r.subjects.find(s => s.count) || r.subjects[0]).code; return loadBank(); } }
  catch (e) { toast(e.message, 'bad'); }
  if (S.view === 'bank' && !S.mode) { const m = $('#main'); if (m) m.innerHTML = vBank(true); }
}
function vBank(inner) {
  if (!inner) { if (!S.qb || !S.qb.items) after.push(() => loadBank()); }
  const B = S.qb || {}; const subs = B.subjects || []; const sub = subs.find(s => s.code === B.subject); const f = B.f || {};
  const dlT = fmt => `/api/qbank/template.${fmt}${B.subject ? '?subject=' + encodeURIComponent(B.subject) : ''}`;
  const acts = `<div class="row"><span class="sm mut">Template:</span><button class="btn sm" data-act="dlTpl" data-f="xlsx">Excel</button><button class="btn sm" data-act="dlTpl" data-f="docx">Word</button><button class="btn sm ghost" data-act="dlTpl" data-f="csv">CSV</button></div><label class="btn pri">${icon('upload')}Upload Excel / Word / PDF<input type="file" accept=".xlsx,.xlsm,.docx,.pdf,.csv" data-upload hidden></label>`;
  if (!B.items) return head('Question bank', '', acts) + '<div class="card"><i class="spin"></i> Loading…</div>';
  let items = B.items.slice();
  if (f.type) items = items.filter(q => q.type === f.type); if (f.bloom) items = items.filter(q => q.bloom === f.bloom); if (f.co) items = items.filter(q => q.co === f.co); if (f.difficulty) items = items.filter(q => (q.difficulty || 'Medium') === f.difficulty); if (f.topic) items = items.filter(q => (q.topic || '') === f.topic);
  if (f.q) { const k = f.q.toLowerCase(); items = items.filter(q => q.text.toLowerCase().includes(k)); }
  const st = B.stats || {}; const tot = st.total || 0;
  const fsel = (k, l, opts) => `<label class="f">${l}<select data-qbf="${k}"><option value="">All</option>${opts.map(([v, t]) => `<option value="${esc(v)}" ${f[k] === v ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select></label>`;
  const topics = Object.keys(st.topic || {}).filter(t => t !== '—').sort(); const cos = [...new Set([...(sub ? sub.cos.map(c => c.co) : []), ...Object.keys(st.co || {}).filter(x => x !== '—')])].sort();
  const bloomBar = `<div class="bloombar" role="img" aria-label="Bloom's level mix">${BLOOM.map(([l]) => { const n = (st.bloom || {})[l] || 0; return n ? `<span style="flex:${n};--b:${BCOL[l]}" title="${l}: ${n}">${n / tot > .07 ? l : ''}</span>` : ''; }).join('')}${(st.bloom || {})['—'] ? `<span style="flex:${st.bloom['—']};--b:var(--line)" title="Not set: ${st.bloom['—']}"></span>` : ''}</div><div class="row sm">${BLOOM.map(([l, n]) => `<span class="row" style="gap:4px"><i class="sw" style="--b:${BCOL[l]}"></i>${l} ${n} <b>${(st.bloom || {})[l] || 0}</b></span>`).join('')}</div>`;
  const allSel = items.length && items.every(q => B.sel.has(q.id));
  return head('Question bank', 'Upload questions in your college template — Excel, Word or PDF. Each question carries Bloom’s level and CO-PO mapping, so papers can be drawn by rules and outcomes measured.', acts) +
  `<div class="tabs subtabs">${subs.map(s => `<button class="${s.code === B.subject ? 'on' : ''}" data-act="qbSub" data-v="${esc(s.code)}">${esc(s.code)} <span class="mut">${esc(s.name)}</span> <b>${s.count}</b></button>`).join('')}<button data-act="subjNew">+ Subject</button></div>
  ${sub ? `<div class="grid g2"><div class="card grid" style="gap:10px"><div class="row"><div><h3>${esc(sub.code)} — ${esc(sub.name)}</h3><p class="sm mut" style="margin:0">${[sub.year && 'Year ' + sub.year, sub.sem && 'Semester ' + sub.sem, sub.dept, sub.faculty].filter(Boolean).map(esc).join(' · ')}</p></div><span class="sp"></span><button class="btn sm" data-act="subjEdit">Edit subject & COs</button></div>
    ${sub.cos && sub.cos.length ? `<table class="cotab"><thead><tr><th>CO</th><th>Course outcome</th><th>PO mapping</th></tr></thead><tbody>${sub.cos.map(c => `<tr><td><b>${esc(c.co)}</b></td><td class="sm">${esc(c.statement || '—')}</td><td class="sm">${Object.entries(c.map || {}).map(([p, n]) => `<span class="po s${n}">${esc(p)}<i>${n}</i></span>`).join(' ') || '<span class="mut">—</span>'}</td></tr>`).join('')}</tbody></table>` : '<p class="sm mut">No course outcomes yet. Add them so questions can be mapped and CO attainment reported.</p>'}</div>
   <div class="card grid" style="gap:10px"><div class="row"><h3>${tot} questions · ${st.marks || 0} marks</h3><span class="sp"></span>${can('download') ? `<button class="btn sm" data-act="qbExport">Export to Excel</button>` : ''}<button class="btn sm" data-act="bqNew">+ Add question</button></div>${bloomBar}
    <div class="row sm">${Object.entries(st.type || {}).map(([t, n]) => `<span class="chip">${esc(QT[t] || t)} <b>${n}</b></span>`).join('')}${DIFFS.map(d => (st.difficulty || {})[d] ? `<span class="chip">${d} <b>${st.difficulty[d]}</b></span>` : '').join('')}</div>
    <div class="row sm"><span class="mut">CO coverage:</span>${cos.map(c => `<span class="chip ${(st.co || {})[c] ? '' : 'bad'}">${esc(c)} <b>${(st.co || {})[c] || 0}</b></span>`).join('') || '<span class="mut">—</span>'}</div></div></div>
  <div class="card grid g4" style="gap:12px">${fsel('type', 'Type', Object.entries(QT))}${fsel('bloom', "Bloom's level", BLOOM.map(([l, n]) => [l, l + ' ' + n]))}${fsel('co', 'CO', cos.map(c => [c, c]))}${fsel('difficulty', 'Difficulty', DIFFS.map(d => [d, d]))}${fsel('topic', 'Unit / topic', topics.map(t => [t, t]))}<label class="f">Search<input data-qbq value="${esc(f.q || '')}" placeholder="Words in the question"></label></div>
  <div class="card scroll"><div class="row" style="margin-bottom:8px"><b>${items.length} shown</b><span class="sp"></span>${B.sel.size ? `<button class="btn sm alarm" data-act="bqDelSel">Delete ${B.sel.size} selected</button>` : ''}</div>
   <table class="stack qbt"><thead><tr><th><input type="checkbox" data-qbsel="*" ${allSel ? 'checked' : ''} aria-label="Select all"></th><th>Question</th><th>Bloom</th><th>CO / PO</th><th>Level</th><th>Unit</th><th class="r">Marks</th><th></th></tr></thead><tbody>${items.slice(0, 400).map(q => `<tr><td><input type="checkbox" data-qbsel="${q.id}" ${B.sel.has(q.id) ? 'checked' : ''} aria-label="Select"></td><td><span class="qbadge sm">${esc(QTI[q.type])}</span> ${esc(q.text.length > 180 ? q.text.slice(0, 180) + '…' : q.text)}<div class="sm mut">${esc(bankAns(q))}${q.byName ? ' · ' + esc(q.byName) : ''}${q.src && q.src !== 'manual' && q.src !== 'demo' ? ' · from ' + esc(q.src) : ''}</div></td><td>${bloomChip(q.bloom)}</td><td class="sm"><b>${esc(q.co || '—')}</b><div class="mut">${esc((q.po || []).join(', '))}</div></td><td class="sm">${esc(q.difficulty || 'Medium')}</td><td class="sm">${esc(q.topic || '')}</td><td class="r">${q.marks}</td><td class="nw"><button class="btn sm ghost" data-act="bqEdit" data-id="${q.id}">Edit</button></td></tr>`).join('') || `<tr><td colspan="8" class="mut">No questions${f.type || f.bloom || f.co || f.q ? ' match these filters' : ' in this subject yet — download a template, fill it and upload it'}.</td></tr>`}</tbody></table>${items.length > 400 ? `<p class="sm mut">Showing the first 400 — narrow with the filters.</p>` : ''}</div>` : `<div class="card grid" style="gap:10px"><h3>Start your question bank</h3><p class="mut">Add a subject (code, name, year, semester and its course outcomes), then download the template, fill it and upload it.</p><div><button class="btn pri" data-act="subjNew">+ Add subject</button></div></div>`}`;
}
const bankAns = q => q.type === 'mcq' ? 'Answer: ' + String.fromCharCode(65 + q.answer) + ') ' + (q.options || [])[q.answer] : q.type === 'msq' ? 'Answers: ' + (q.answers || []).map(i => String.fromCharCode(65 + i)).join(', ') : q.type === 'tf' ? 'Answer: ' + (q.answer ? 'False' : 'True') : q.type === 'num' ? `Answer: ${q.answer}${q.unit ? ' ' + q.unit : ''}${q.tol ? ' ± ' + q.tol : ''}` : q.type === 'fill' ? 'Accepts: ' + (q.accepted || []).join(' | ') : q.type === 'code' ? `${q.lang} · ${(q.tests || []).length} tests (${(q.tests || []).filter(t => t.hidden).length} hidden)` : q.model ? 'Model answer: ' + q.model.slice(0, 90) + (q.model.length > 90 ? '…' : '') : 'Keywords: ' + (q.keywords || []).join(', ');

function upPreview() {
  const r = S.up; const subs = (S.qb && S.qb.subjects) || []; const inc = r.items.filter(i => !S.upx.has(i.i)).length;
  const bl = {}; r.items.forEach(i => { bl[i.bloom || '—'] = (bl[i.bloom || '—'] || 0) + 1; });
  return `<div class="row"><div><h2>Check before importing</h2><p class="sm mut" style="margin:0">${esc(r.filename)} · ${esc(r.kind)} file</p></div><span class="sp"></span><button class="btn ghost sm" data-act="close">Close</button></div>
  <div class="grid g4">${kpi('Questions read', r.items.length, 'ok')}${kpi('Rows to fix', r.errors.length, r.errors.length ? 'bad' : '')}${kpi('Already in bank', r.items.filter(i => i.dup).length)}${kpi('Will import', inc)}</div>
  <div class="grid g3"><label class="f">Import into subject<input id="upSub" list="upSubs" value="${esc(r.subject || '')}" placeholder="Subject code e.g. CS301" style="text-transform:uppercase"><datalist id="upSubs">${subs.map(s => `<option value="${esc(s.code)}">${esc(s.name)}</option>`).join('')}</datalist></label>
   ${r.subjectKnown ? '' : `<label class="f">Subject name (new subject)<input id="upName" value="${esc(r.meta.name || '')}"></label><div class="grid g2" style="gap:8px"><label class="f">Year<input id="upYear" type="number" min="1" max="6" value="${esc(r.meta.year || '')}"></label><label class="f">Semester<input id="upSem" type="number" min="1" max="12" value="${esc(r.meta.sem || '')}"></label></div>`}</div>
  ${r.cos.length ? `<p class="sm ok-t">CO-PO matrix found for ${r.cos.length} course outcomes — it will be saved with the subject if the subject has none yet.</p>` : ''}
  ${r.errors.length ? `<div class="uperr"><b>These rows were not read — fix them in the file and upload again:</b>${r.errors.map(e => `<div><span class="chip bad">${esc(e.where)}</span> ${esc(e.text || '')}<ul>${e.msgs.map(m => `<li>${esc(m)}</li>`).join('')}</ul></div>`).join('')}</div>` : ''}
  ${r.warnings.length ? `<details class="upwarn"><summary>${r.warnings.length} note${r.warnings.length > 1 ? 's' : ''} (imported anyway)</summary>${r.warnings.map(e => `<div class="sm"><b>${esc(e.where)}</b> ${e.msgs.map(esc).join(' ')}</div>`).join('')}</details>` : ''}
  <div class="row sm"><span class="mut">Bloom mix:</span>${Object.entries(bl).map(([k, n]) => `${k === '—' ? '<span class="chip">not set ' + n + '</span>' : bloomChip(k) + ' ' + n}`).join(' ')}</div>
  <div class="scroll" style="max-height:44vh"><table class="stack qbt"><thead><tr><th><input type="checkbox" data-upx="*" ${inc === r.items.length ? 'checked' : ''} aria-label="Include all"></th><th>Question</th><th>Bloom</th><th>CO / PO</th><th>Level</th><th class="r">Marks</th></tr></thead><tbody>${r.items.map(i => `<tr class="${S.upx.has(i.i) ? 'off' : ''}"><td><input type="checkbox" data-upx="${i.i}" ${S.upx.has(i.i) ? '' : 'checked'} aria-label="Include"></td><td><span class="qbadge sm">${esc(QTI[i.type])}</span> ${esc(i.text.slice(0, 160))}${i.dup ? ' <span class="chip warn">already in bank</span>' : ''}${i.blockers.map(b => ` <span class="chip bad">${esc(b)}</span>`).join('')}<div class="sm mut">${esc(i.answerText || '')}${i.options && i.type !== 'tf' ? ' · ' + i.options.length + ' options' : ''}</div></td><td>${bloomChip(i.bloom)}</td><td class="sm"><b>${esc(i.co || '—')}</b><div class="mut">${esc((i.po || []).join(', '))}</div></td><td class="sm">${esc(i.difficulty)}</td><td class="r">${i.marks}</td></tr>`).join('')}</tbody></table></div>
  <div class="row"><span class="sm mut">Duplicates are skipped automatically.</span><span class="sp"></span><button class="btn ghost" data-act="close">Cancel</button><button class="btn pri" data-act="upImport" ${inc ? '' : 'disabled'}>Import ${inc} question${inc === 1 ? '' : 's'}</button></div>`;
}

function subjForm(s) {
  const isNew = !s; s = s || { cos: [1, 2, 3, 4, 5].map(n => ({ co: 'CO' + n, statement: '', map: {}, target: 60 })) }; S.sf = JSON.parse(JSON.stringify(s));
  return `<div class="row"><h2>${isNew ? 'Add a subject' : 'Edit ' + esc(s.code)}</h2><span class="sp"></span><button class="btn ghost sm" data-act="close">Close</button></div>
  <form data-form="subject" class="grid" style="gap:14px"><div class="grid g3"><label class="f">Subject code *<input name="code" required value="${esc(s.code || '')}" ${isNew ? '' : 'readonly'} style="text-transform:uppercase" placeholder="CS301"></label><label class="f">Subject name *<input name="name" required value="${esc(s.name || '')}"></label><label class="f">Department<input name="dept" value="${esc(s.dept || '')}" list="deptList"><datalist id="deptList">${((COL() || {}).departments || []).map(d => `<option value="${esc(d)}">`).join('')}</datalist></label><label class="f">Year<input name="year" type="number" min="1" max="6" value="${esc(s.year || '')}"></label><label class="f">Semester<input name="sem" type="number" min="1" max="12" value="${esc(s.sem || '')}"></label><label class="f">Faculty / paper setter<input name="faculty" value="${esc(s.faculty || '')}"></label></div>
  <div class="grid" style="gap:8px"><div class="row"><b>Course outcomes and CO-PO mapping</b><span class="sp"></span><button type="button" class="btn sm" data-act="coAdd">+ CO</button></div><p class="sm mut" style="margin:0">PO mapping: write strengths like <code>PO1:3, PO2:2, PSO1:1</code> (3 = high, 2 = medium, 1 = low). Target: the score a student needs on this CO’s questions to count as attained.</p><div id="coRows">${coRows()}</div></div>
  <div class="row"><span class="sp"></span><button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn pri">Save subject</button></div></form>`;
}
const coRows = () => S.sf.cos.map((c, i) => `<div class="corow"><b>${esc(c.co)}</b><input data-co="${i}:statement" value="${esc(c.statement || '')}" placeholder="Students will be able to…"><input data-co="${i}:map" value="${esc(Object.entries(c.map || {}).map(([k, v]) => k + ':' + v).join(', '))}" placeholder="PO1:3, PO2:2"><span class="pctin"><input data-co="${i}:target" type="number" min="0" max="100" value="${c.target ?? 60}" aria-label="Target %"><b>%</b></span><button type="button" class="iconx" data-act="coRm" data-i="${i}" aria-label="Remove">×</button></div>`).join('');
const parseMap = v => { const m = {}; for (const p of String(v || '').split(/[,;]+/)) { const x = p.trim().toUpperCase().match(/^(PSO|PO)\s*(\d{1,2})\s*[:=\-]?\s*([123])?$/); if (x) m[x[1] + +x[2]] = +(x[3] || 3); } return m; };

function bankForm(q) {
  const sub = (S.qb.subjects || []).find(s => s.code === S.qb.subject) || { cos: [] }; S.bq = q ? JSON.parse(JSON.stringify(q)) : { type: 'mcq', marks: 1, bloom: 'L1', difficulty: 'Medium', options: ['', '', '', ''], answer: 0 };
  const b = S.bq; const langs = S.qb.langs || {}; const L = x => String.fromCharCode(65 + x);
  const ansVal = b.type === 'mcq' ? L(b.answer || 0) : b.type === 'msq' ? (b.answers || []).map(L).join(', ') : b.type === 'num' ? (b.answer ?? '') : b.type === 'fill' ? (b.accepted || []).join(' | ') : '';
  const body = b.type === 'mcq' || b.type === 'msq' ? `<label class="f">Options — one per line<textarea name="options" style="min-height:110px">${esc((b.options || []).join('\n'))}</textarea></label><label class="f">${b.type === 'mcq' ? 'Correct option letter' : 'Correct option letters (e.g. A, C)'}<input name="answer" value="${esc(ansVal)}" required></label>`
    : b.type === 'tf' ? `<label class="f">Correct answer<select name="answer"><option value="0" ${!b.answer ? 'selected' : ''}>True</option><option value="1" ${b.answer === 1 ? 'selected' : ''}>False</option></select></label>`
    : b.type === 'num' ? `<div class="grid g3"><label class="f">Correct answer<input name="answer" value="${esc(ansVal)}" inputmode="decimal" required></label><label class="f">± Tolerance<input name="tol" type="number" step="any" min="0" value="${b.tol || 0}"></label><label class="f">Unit<input name="unit" value="${esc(b.unit || '')}"></label></div>`
    : b.type === 'fill' ? `<label class="f">Accepted answers — separate with |<input name="answer" value="${esc(ansVal)}" required></label>`
    : b.type === 'short' ? `<label class="f">Model answer<textarea name="model" style="min-height:100px">${esc(b.model || '')}</textarea></label><label class="f">Keywords (comma separated)<input name="keywords" value="${esc((b.keywords || []).join(', '))}"></label>`
    : `<div class="grid g3"><label class="f">Language<select name="lang">${Object.entries(langs).map(([v, l]) => `<option value="${v}" ${b.lang === v ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select></label></div><label class="f">Starter code<textarea name="starter" class="mono">${esc(b.starter || '')}</textarea></label><label class="f">Model solution (optional)<textarea name="model" class="mono">${esc(b.model || '')}</textarea></label><label class="f">Test cases — one per line: <code>input => expected output</code>, \\n for a new line, start with [hidden] for hidden tests<textarea name="tests" class="mono">${esc((b.tests || [{ input: '', output: '' }]).filter(t => t.input || t.output).map(t => (t.hidden ? '[hidden] ' : '') + String(t.input).replace(/\n$/, '').replace(/\n/g, '\\n') + ' => ' + String(t.output).replace(/\n/g, '\\n')).join('\n'))}</textarea></label>`;
  return `<div class="row"><h2>${q ? 'Edit question' : 'Add a question'} · ${esc(S.qb.subject)}</h2><span class="sp"></span><button class="btn ghost sm" data-act="close">Close</button></div>
  <form data-form="bankq" class="grid" style="gap:12px"><div class="grid g3"><label class="f">Type<select name="type" data-bqtype>${Object.entries(QT).map(([v, l]) => `<option value="${v}" ${b.type === v ? 'selected' : ''}>${l}</option>`).join('')}</select></label><label class="f">Marks<input name="marks" type="number" min="0.5" step="0.5" value="${b.marks}"></label><label class="f">Section<input name="section" value="${esc(b.section || '')}" placeholder="Part A"></label></div>
  <label class="f">Question<textarea name="text" required style="min-height:80px">${esc(b.text || '')}</textarea></label>${body}
  <div class="grid g3"><label class="f">Bloom's level<select name="bloom">${BLOOM.map(([l, n]) => `<option value="${l}" ${b.bloom === l ? 'selected' : ''}>${l} — ${n}</option>`).join('')}</select></label><label class="f">CO<input name="co" list="coList" value="${esc(b.co || '')}" placeholder="CO1"><datalist id="coList">${sub.cos.map(c => `<option value="${esc(c.co)}">${esc(c.statement)}</option>`).join('')}</datalist></label><label class="f">PO / PSO<input name="po" value="${esc((b.po || []).join(', '))}" placeholder="PO1, PO2"></label><label class="f">Difficulty<select name="difficulty">${DIFFS.map(d => `<option ${(b.difficulty || 'Medium') === d ? 'selected' : ''}>${d}</option>`).join('')}</select></label><label class="f">Unit / topic<input name="topic" list="topicList" value="${esc(b.topic || '')}"><datalist id="topicList">${Object.keys((S.qb.stats || {}).topic || {}).filter(t => t !== '—').map(t => `<option value="${esc(t)}">`).join('')}</datalist></label></div>
  <div class="row">${q ? `<button type="button" class="btn ghost alarm" data-act="bqDel" data-id="${q.id}">Delete</button>` : ''}<span class="sp"></span><button type="button" class="btn ghost" data-act="close">Cancel</button><button class="btn pri">Save question</button></div></form>`;
}
function bankPayload(f) {
  const b = S.bq; const v = n => f[n] ? f[n].value : ''; const t = v('type'); const idx = s => { const m = String(s).trim().toUpperCase().match(/^[A-H]$/); return m ? m[0].charCodeAt(0) - 65 : -1; };
  const o = { id: b.id, subject: S.qb.subject, type: t, text: v('text'), marks: +v('marks') || 1, section: v('section'), bloom: v('bloom'), co: v('co').toUpperCase(), po: v('po'), difficulty: v('difficulty'), topic: v('topic') };
  if (t === 'mcq' || t === 'msq') { o.options = v('options').split('\n').map(x => x.trim()).filter(Boolean); if (t === 'mcq') { o.answer = idx(v('answer')); if (o.answer < 0 || o.answer >= o.options.length) throw new Error('Write the letter of the correct option, e.g. B.'); } else { o.answers = v('answer').split(/[,\s]+/).map(idx).filter(i => i >= 0 && i < o.options.length); if (!o.answers.length) throw new Error('Write the correct option letters, e.g. A, C.'); } }
  else if (t === 'tf') o.answer = +v('answer');
  else if (t === 'num') { o.answer = v('answer'); o.tol = +v('tol') || 0; o.unit = v('unit'); }
  else if (t === 'fill') o.accepted = v('answer');
  else if (t === 'short') { o.model = v('model'); o.keywords = v('keywords').split(',').map(x => x.trim()).filter(Boolean); }
  else { o.lang = v('lang'); o.starter = v('starter'); o.model = v('model'); o.timeLimit = 2; o.tests = v('tests').split('\n').map(l => l.trim()).filter(l => l.includes('=>')).map(l => { const h = /^\[hidden\]\s*/i.test(l); l = l.replace(/^\[hidden\]\s*/i, ''); const k = l.indexOf('=>'); return { input: l.slice(0, k).trim().replace(/\\n/g, '\n') + '\n', output: l.slice(k + 2).trim().replace(/\\n/g, '\n'), hidden: h }; }); }
  return o;
}

/* ---------- builder: rules that draw a different paper for every student ---------- */
function drawEditor(d) {
  d.draw = d.draw || []; const n = d.draw.reduce((s, r) => s + (+r.count || 0), 0);
  return `<div class="card grid" style="gap:12px"><div class="row"><h3 style="margin:0">Random paper from the question bank</h3>${n ? `<span class="chip">${n} question${n > 1 ? 's' : ''} per student</span>` : ''}<span class="sp"></span><button class="btn sm" data-act="drAdd">+ Rule</button>${d.draw.length ? '<button class="btn sm pri" data-act="drPreview">Preview two students</button>' : ''}</div>
  <p class="sm mut" style="margin:0">Each rule draws questions at random for every student — for example “6 MCQs from Unit 2 at Bloom L1–L2” and “1 written answer for CO3”. Students sit different but equivalent papers. Fixed questions below are added to every paper.</p>
  ${d.draw.map(ruleHtml).join('')}</div>`;
}
function ruleHtml(r, i) {
  const subs = (S.bank && S.bank.subjects) || []; const sub = subs.find(s => s.code === r.subject) || { cos: [], topics: [] }; const st = ((S.drawInfo || {}).rules || [])[i];
  const tog = (f, v, l) => `<button type="button" class="tg ${(r[f] || []).includes(v) ? 'on' : ''}" data-act="drTog" data-i="${i}" data-f="${f}" data-v="${esc(v)}" ${f === 'blooms' ? `style="--b:${BCOL[v]}"` : ''}>${esc(l || v)}</button>`;
  return `<div class="drule"><div class="row"><b>Rule ${i + 1}</b><label class="row sm" style="gap:6px">Draw<input type="number" min="1" max="200" data-dr="${i}:count" value="${r.count}" style="width:76px"></label><label class="row sm" style="gap:6px">from<select data-dr="${i}:subject" style="width:auto">${subs.map(s => `<option value="${esc(s.code)}" ${s.code === r.subject ? 'selected' : ''}>${esc(s.code)} · ${esc(s.s)} (${s.count || 0})</option>`).join('')}</select></label><input data-dr="${i}:section" value="${esc(r.section || '')}" placeholder="Section (e.g. Part A)" style="width:170px"><label class="row sm" style="gap:6px">Marks each<input type="number" min="0" step="0.5" data-dr="${i}:marks" value="${r.marks || ''}" placeholder="as in bank" style="width:100px"></label><span class="sp"></span><span class="sm" id="drs${i}">${st ? (st.short ? `<span class="chip bad">only ${st.available} available</span>` : `<span class="chip ok">${st.matching} match · ${st.variety}% variety</span>`) : ''}</span><button class="iconx" data-act="drRm" data-i="${i}" aria-label="Remove rule">×</button></div>
   <div class="tgs"><span class="sm mut">Type</span>${Object.entries(QT).map(([v, l]) => tog('types', v, l)).join('')}</div>
   <div class="tgs"><span class="sm mut">Bloom</span>${BLOOM.map(([l, n]) => tog('blooms', l, l + ' ' + n)).join('')}</div>
   ${sub.cos.length ? `<div class="tgs"><span class="sm mut">CO</span>${sub.cos.map(c => tog('cos', c.co)).join('')}</div>` : ''}
   <div class="tgs"><span class="sm mut">Level</span>${DIFFS.map(x => tog('diffs', x)).join('')}${sub.topics && sub.topics.length ? `<span class="sm mut" style="margin-left:10px">Unit</span>${sub.topics.map(t => tog('topics', t)).join('')}` : ''}</div>
   <p class="sm mut" style="margin:0">Nothing selected in a row means “any”.</p></div>`;
}
let drawT = 0;
function drawCheck() { clearTimeout(drawT); drawT = setTimeout(async () => { const d = S.draft; if (!d || !(d.draw || []).length) return; try { S.drawInfo = await api('POST', '/api/exams/draw-check', { draw: d.draw }); S.drawInfo.rules.forEach((st, i) => { const el = $('#drs' + i); if (el) el.innerHTML = st.short ? `<span class="chip bad">only ${st.available} available</span>` : `<span class="chip ok">${st.matching} match · ${st.variety}% variety</span>`; }); } catch { } }, 350); }

/* ---------- outcome analytics: CO attainment, PO attainment, Bloom's levels ---------- */
function obeCard(at) {
  const subs = D.subjects || []; const per = {}; const bl = {}; let tagged = 0;
  for (const a of at) {
    const e = byE(a.examId); if (!e) continue; const mine = {};
    for (const q of aqsOf(a)) {
      const got = Math.max(0, (a.qmarks || {})[q.id] || 0), mx = q.marks || 0; if (!mx) continue;
      if (q.bloom) { const b = bl[q.bloom] = bl[q.bloom] || { g: 0, m: 0, n: 0 }; b.g += got; b.m += mx; b.n++; }
      if (q.co) { tagged++; const k = e.code + '|' + q.co; const x = mine[k] = mine[k] || { g: 0, m: 0 }; x.g += got; x.m += mx; }
    }
    for (const [k, x] of Object.entries(mine)) { const p = per[k] = per[k] || { pcts: [], g: 0, m: 0, qs: 0 }; p.pcts.push(x.g / x.m * 100); p.g += x.g; p.m += x.m; }
  }
  if (!tagged && !Object.keys(bl).length) return `<div class="card"><h3>Outcome attainment</h3><p class="sm mut">Tag questions with a CO and Bloom’s level — in the paper builder or the question bank — to see CO / PO attainment and Bloom-level performance here.</p></div>`;
  const bySub = groupBy(Object.keys(per), k => k.split('|')[0]);
  const lvl = p => p >= 70 ? 3 : p >= 60 ? 2 : p >= 50 ? 1 : 0;
  const blocks = Object.entries(bySub).map(([code, keys]) => {
    const s = subs.find(x => x.code === code) || { name: code, cos: [] }; const rows = keys.sort().map(k => { const co = k.split('|')[1]; const def = s.cos.find(c => c.co === co) || {}; const tg = def.target ?? 60; const p = per[k]; const att = p.pcts.filter(x => x >= tg).length / p.pcts.length * 100; return { co, def, tg, avg: p.g / p.m * 100, att, n: p.pcts.length, L: lvl(att) }; });
    const po = {}; for (const r of rows) for (const [k, w] of Object.entries(r.def.map || {})) { const x = po[k] = po[k] || { s: 0, w: 0 }; x.s += r.L * w; x.w += w; }
    const pos = Object.keys(po).sort((a, b) => (a.startsWith('PSO') - b.startsWith('PSO')) || (+a.replace(/\D/g, '') - +b.replace(/\D/g, '')));
    return `<div class="grid" style="gap:10px"><h3>${esc(code)} — ${esc(s.name)}</h3><div class="scroll"><table class="cotab"><thead><tr><th>CO</th><th>Course outcome</th><th class="r">Average score</th><th class="r">Students ≥ target</th><th class="r">Attainment level</th></tr></thead><tbody>${rows.map(r => `<tr><td><b>${esc(r.co)}</b></td><td class="sm">${esc(r.def.statement || '')}</td><td class="r">${Math.round(r.avg)}%</td><td class="r">${Math.round(r.att)}% <span class="sm mut">of ${r.n} (target ${r.tg}%)</span></td><td class="r"><span class="lvl l${r.L}">${r.L}</span></td></tr>`).join('')}</tbody></table></div>
     ${pos.length ? `<div class="row sm"><span class="mut">PO attainment (0–3, from the CO-PO matrix):</span>${pos.map(k => { const v = po[k].s / po[k].w; return `<span class="po s${Math.max(1, Math.round(v))}">${esc(k)}<i>${v.toFixed(2)}</i></span>`; }).join('')}</div>` : `<p class="sm mut" style="margin:0">Add the CO-PO matrix to ${esc(code)} in the question bank to compute PO attainment.</p>`}</div>`;
  }).join('');
  const blHtml = BLOOM.filter(([l]) => bl[l]).map(([l, n]) => ({ l: `${l} ${n}`, v: bl[l].g / bl[l].m * 100, t: Math.round(bl[l].g / bl[l].m * 100) + '%', c: BCOL[l] }));
  return `<div class="card grid" style="gap:18px"><div class="row"><h3 style="margin:0">Outcome attainment (OBE)</h3><span class="sp"></span><span class="sm mut">Level 3: ≥70% of students reach the target · 2: ≥60% · 1: ≥50%</span></div>${blocks || '<p class="sm mut">No CO-tagged questions in these results.</p>'}
   ${blHtml.length ? `<div class="grid" style="gap:8px"><h3>Performance by Bloom’s level</h3><div class="bars">${blHtml.map(b => `<div class="bar"><span class="lb">${esc(b.l)}</span><span class="tr"><span class="fl" style="width:${Math.max(2, b.v)}%;background:${b.c}"></span></span><span class="r">${b.t}</span></div>`).join('')}</div><p class="sm mut" style="margin:0">Higher-order levels (L4–L6) usually score lower; a big drop shows where teaching needs to move beyond recall.</p></div>` : ''}</div>`;
}

/* ---------- actions & forms ---------- */
Object.assign(A, {
  colNew: () => modal(colForm(null), 'wide'),
  colEdit: b => modal(colForm((D.platform.colleges || []).find(c => c.id === b.dataset.id)), 'wide'),
  cprofEdit: () => modal(colForm(S.cprof, 'self'), 'wide'),
  colEnter: async b => { try { await api('POST', `/api/colleges/${b.dataset.id}/enter`, {}); stopAll(); S.qb = null; S.bank = null; S.cprof = null; await boot(); toast('You are managing ' + (COL() || {}).name); } catch (e) { toast(e.message, 'bad'); } },
  colLeave: async () => { try { await api('POST', '/api/colleges/leave', {}); stopAll(); S.qb = null; S.bank = null; S.cprof = null; await boot(); } catch (e) { toast(e.message, 'bad'); } },
  copy: async b => { try { await navigator.clipboard.writeText(b.dataset.t); toast('Copied'); } catch { modal(`<h2>Copy this</h2><div class="code" style="word-break:break-all">${esc(b.dataset.t)}</div><div class="row"><span class="sp"></span><button class="btn" data-act="close">Close</button></div>`); } },
  genPw: () => { const i = $('#modal [name=adminPassword]'); if (i) { i.value = genPw(); i.type = 'text'; } },
  logoClear: () => { S.clogo = ''; const p = $('#logoPrev'); if (p) p.innerHTML = logoPrev(); },
  qbSub: b => { S.qb.sel = new Set(); S.qb.f = {}; loadBank(b.dataset.v); },
  dlTpl: b => download(`/api/qbank/template.${b.dataset.f}${S.qb && S.qb.subject ? '?subject=' + encodeURIComponent(S.qb.subject) : ''}`, `${(COL() || {}).code || 'college'}_${(S.qb && S.qb.subject) || 'QuestionBank'}_template.${b.dataset.f}`),
  qbExport: () => download('/api/qbank/export.xlsx?subject=' + encodeURIComponent(S.qb.subject), `${(COL() || {}).code}_${S.qb.subject}_question_bank.xlsx`),
  subjNew: () => modal(subjForm(null), 'wide'),
  subjEdit: () => modal(subjForm((S.qb.subjects || []).find(s => s.code === S.qb.subject)), 'wide'),
  coAdd: () => { syncCos(); const n = S.sf.cos.length + 1; S.sf.cos.push({ co: 'CO' + n, statement: '', map: {}, target: 60 }); $('#coRows').innerHTML = coRows(); },
  coRm: b => { syncCos(); S.sf.cos.splice(+b.dataset.i, 1); S.sf.cos.forEach((c, i) => c.co = 'CO' + (i + 1)); $('#coRows').innerHTML = coRows(); },
  bqNew: () => modal(bankForm(null), 'wide'),
  bqEdit: b => modal(bankForm(S.qb.items.find(q => q.id === b.dataset.id)), 'wide'),
  bqDel: b => confirmBox('Delete this question?', 'It is removed from the bank. Exams already sat keep their copy.', 'Delete', async () => { try { await api('POST', '/api/qbank/delete', { ids: [b.dataset.id] }); closeModal(); toast('Deleted'); loadBank(); } catch (e) { toast(e.message, 'bad'); } }, true),
  bqDelSel: () => confirmBox(`Delete ${S.qb.sel.size} questions?`, 'They are removed from the bank. Exams already sat keep their copies.', 'Delete', async () => { try { const r = await api('POST', '/api/qbank/delete', { ids: [...S.qb.sel] }); S.qb.sel = new Set(); toast(r.deleted + ' deleted'); loadBank(); } catch (e) { toast(e.message, 'bad'); } }, true),
  upImport: async b => { const r = S.up; const code = ($('#upSub').value || '').trim().toUpperCase(); if (!code) { toast('Choose the subject code', 'warn'); return; } b.disabled = true; b.textContent = 'Importing…';
    try { const x = await api('POST', '/api/qbank/import', { token: r.token, subject: code, subjectName: $('#upName') ? $('#upName').value : undefined, year: $('#upYear') ? $('#upYear').value : undefined, sem: $('#upSem') ? $('#upSem').value : undefined, exclude: [...S.upx] }); closeModal(); toast(`Imported ${x.imported} question${x.imported === 1 ? '' : 's'} into ${x.subject.code}${x.duplicates ? ` · ${x.duplicates} duplicates skipped` : ''}${x.failed.length ? ` · ${x.failed.length} rejected` : ''}`, x.failed.length ? 'warn' : ''); S.bank = null; loadBank(x.subject.code); }
    catch (e) { toast(e.message, 'bad'); b.disabled = false; b.textContent = 'Import'; } },
  drAdd: async () => { await ensureBank(); const d = S.draft; d.draw = d.draw || []; const subs = S.bank.subjects || []; const code = (subs.find(s => s.code === d.code) || subs[0] || {}).code || d.code; d.draw.push({ subject: code, count: 5, section: d.draw.length ? 'Part ' + String.fromCharCode(65 + d.draw.length) : 'Part A', marks: 0, types: [], blooms: [], cos: [], diffs: [], topics: [] }); render(); drawCheck(); },
  drRm: b => { S.draft.draw.splice(+b.dataset.i, 1); render(); drawCheck(); },
  drTog: b => { const r = S.draft.draw[+b.dataset.i]; const f = b.dataset.f, v = b.dataset.v; const l = r[f] = r[f] || []; const k = l.indexOf(v); if (k >= 0) l.splice(k, 1); else l.push(v); b.classList.toggle('on'); drawCheck(); },
  drPreview: async () => { try { const r = await api('POST', '/api/exams/draw-check', { draw: S.draft.draw }); const col = (s, n) => `<div class="card grid" style="gap:6px"><b>Student ${n}</b>${s.map((q, i) => `<div class="sm"><span class="qbadge sm">${esc(QTI[q.type])}</span> ${i + 1}. ${esc(q.text)} ${bloomChip(q.bloom)} <span class="mut">${esc(q.co || '')} · ${q.marks}m</span></div>`).join('')}</div>`;
    modal(`<div class="row"><div><h2>Two sample papers</h2><p class="sm mut" style="margin:0">${r.overlap}% of questions are shared between these two students. Each student also gets their own question order.</p></div><span class="sp"></span><button class="btn ghost sm" data-act="close">Close</button></div><div class="grid g2">${col(r.samples[0], 1)}${col(r.samples[1], 2)}</div>`, 'wide'); } catch (e) { toast(e.message, 'bad'); } },
});
function syncCos() { document.querySelectorAll('[data-co]').forEach(el => { const [i, k] = el.dataset.co.split(':'); const c = S.sf.cos[+i]; if (!c) return; if (k === 'map') c.map = parseMap(el.value); else if (k === 'target') c.target = +el.value; else c[k] = el.value; }); }
Object.assign(F, {
  college: async f => { const b = {}; for (const el of f.elements) if (el.name) b[el.name] = el.value; b.logo = S.clogo || ''; b.maxStudents = b.maxStudents ? +b.maxStudents : 0; if (f.dataset.id) b.id = f.dataset.id;
    const platform = f.dataset.mode === 'platform'; if (platform && !b.adminUsername) { delete b.adminUsername; delete b.adminPassword; }
    try { const r = await api('POST', platform ? '/api/colleges' : '/api/college', b); closeModal();
      if (platform && r.admin) { const link = location.origin + '/?college=' + encodeURIComponent(r.college.code); modal(`<h2>${esc(r.college.name)} is ready</h2><p class="mut">Send these sign-in details to the college admin privately. They will set their own password and two-factor sign-in at first sign-in.</p><div class="code" style="font-size:15px;line-height:1.7">Sign-in link: ${esc(link)}<br>College code: ${esc(r.college.code)}<br>Username: ${esc(r.admin.username)}<br>Temporary password: ${esc(b.adminPassword)}</div><div class="row"><span class="sp"></span><button class="btn" data-act="copy" data-t="${esc(`Sign-in link: ${link}\nCollege code: ${r.college.code}\nUsername: ${r.admin.username}\nTemporary password: ${b.adminPassword}`)}">Copy</button><button class="btn pri" data-act="close">Done</button></div>`); }
      else toast('Saved');
      if (platform) await refresh(); else { S.cprof = r.college; const me = await api('GET', '/api/me'); S.college = me.college; render(); } }
    catch (e) { toast(e.message, 'bad'); } },
  subject: async f => { syncCos(); const b = { code: f.code.value, name: f.name.value, dept: f.dept.value, year: f.year.value, sem: f.sem.value, faculty: f.faculty.value, cos: S.sf.cos.filter(c => c.statement || Object.keys(c.map || {}).length) };
    try { const r = await api('POST', '/api/subjects', b); closeModal(); toast('Subject saved'); S.bank = null; loadBank(r.subject.code); } catch (e) { toast(e.message, 'bad'); } },
  bankq: async f => { try { const p = bankPayload(f); const r = await api('POST', '/api/qbank/item', p); closeModal(); toast(p.id ? 'Question updated' : 'Question added'); S.bank = null; loadBank(); } catch (e) { toast(e.message, 'bad'); } },
});
document.addEventListener('change', async e => { const t = e.target;
  if (t.dataset && 'logo' in t.dataset && t.files && t.files[0]) { try { S.clogo = await logoFromFile(t.files[0]); const p = $('#logoPrev'); if (p) p.innerHTML = logoPrev(); } catch (x) { toast(x.message, 'bad'); } t.value = ''; }
  if (t.dataset && 'upload' in t.dataset && t.files && t.files[0]) { const file = t.files[0]; t.value = ''; if (file.size > 10e6) { toast('File is larger than 10 MB', 'bad'); return; } toast('Reading ' + file.name + '…');
    try { const r = await api('POST', '/api/qbank/upload', { filename: file.name, data: await fileB64(file), subject: (S.qb && S.qb.subject) || '' }); S.up = r; S.upx = new Set(r.items.filter(i => i.dup || i.blockers.length).map(i => i.i)); modal(upPreview(), 'wide'); } catch (x) { toast(x.message, 'bad'); } }
  if (t.dataset && t.dataset.qbf !== undefined) { S.qb.f[t.dataset.qbf] = t.value; const m = $('#main'); if (m) m.innerHTML = vBank(true); }
  if (t.dataset && t.dataset.qbsel !== undefined) { const B = S.qb; if (t.dataset.qbsel === '*') { const vis = [...document.querySelectorAll('[data-qbsel]:not([data-qbsel="*"])')].map(x => x.dataset.qbsel); vis.forEach(id => t.checked ? B.sel.add(id) : B.sel.delete(id)); } else t.checked ? B.sel.add(t.dataset.qbsel) : B.sel.delete(t.dataset.qbsel); const m = $('#main'); if (m) m.innerHTML = vBank(true); }
  if (t.dataset && t.dataset.upx !== undefined) { if (t.dataset.upx === '*') { if (t.checked) S.upx.clear(); else S.up.items.forEach(i => S.upx.add(i.i)); } else if (t.checked) S.upx.delete(+t.dataset.upx); else S.upx.add(+t.dataset.upx); const sc = $('#modal .scroll'); const y = sc ? sc.scrollTop : 0; const sub = $('#upSub') ? $('#upSub').value : null; $('#modal .md').innerHTML = upPreview(); if (sub != null && $('#upSub')) $('#upSub').value = sub; const sc2 = $('#modal .scroll'); if (sc2) sc2.scrollTop = y; }
  if (t.dataset && 'bqtype' in t.dataset) { const f = t.form; S.bq.type = t.value; S.bq.text = f.text.value; S.bq.marks = +f.marks.value; if (t.value === 'tf') S.bq.answer = 0; if ((t.value === 'mcq' || t.value === 'msq') && !(S.bq.options || []).length) S.bq.options = ['', '', '', '']; if (t.value === 'code' && !S.bq.lang) S.bq.lang = Object.keys(S.qb.langs || { python: 1 })[0]; const keep = { ...S.bq }; $('#modal .md').innerHTML = bankForm(keep.id ? keep : null); S.bq = keep; const nf = $('#modal form'); nf.type.value = keep.type; nf.text.value = keep.text || ''; }
  if (t.dataset && t.dataset.dr) setRule(t);
});
document.addEventListener('input', e => { const t = e.target;
  if (t.dataset && t.dataset.cq !== undefined) { S.cq = t.value; const pos = t.selectionStart; render(); const n = $('[data-cq]'); if (n) { n.focus(); try { n.setSelectionRange(pos, pos); } catch { } } }
  if (t.dataset && t.dataset.qbq !== undefined) { S.qb.f.q = t.value; clearTimeout(S.qbT); S.qbT = setTimeout(() => { const m = $('#main'); if (!m) return; m.innerHTML = vBank(true); const n = $('[data-qbq]'); if (n) { n.focus(); n.setSelectionRange(n.value.length, n.value.length); } }, 250); }
  if (t.dataset && t.dataset.dr && t.tagName !== 'SELECT') setRule(t, true);
  if (t.name === 'college' && t.form && t.form.dataset.form === 'login') { clearTimeout(S.lgT); S.lgT = setTimeout(async () => { try { const c = await api('GET', '/api/config?college=' + encodeURIComponent(t.value.trim()), null, { quiet: true }); S.cfg.brand = c.brand; const a = $('#lgBrand'); if (a) a.innerHTML = loginBrand(); } catch { } }, 400); }
});
function setRule(t, typing) { const d = S.draft; if (!d) return; const [i, k] = t.dataset.dr.split(':'); const r = d.draw[+i]; if (!r) return; r[k] = k === 'count' ? Math.max(1, +t.value || 1) : k === 'marks' ? +t.value || 0 : t.value; if (k === 'subject') { r.cos = []; r.topics = []; render(); } if (k === 'count' && !typing) render(); drawCheck(); }
function loginBrand() { const b = S.cfg.brand; return b ? `<div class="row lgcol">${b.logo ? `<img class="clogo xl" src="${esc(b.logo)}" alt="">` : ''}<div><b class="disp" style="font-size:22px">${esc(b.name)}</b><div class="sm" style="color:#a9cdd8">${esc(b.tagline || [b.city, b.state].filter(Boolean).join(', '))}</div></div></div>` : `<div class="row">${logo(40)}<span class="disp" style="font-size:22px">${esc(S.cfg.org)}</span></div>`; }

/* ---------------- boot ---------------- */
async function boot() {
  let qc = ''; try { qc = new URLSearchParams(location.search).get('college') || ''; S.lcol = localStorage.getItem('px.college') || ''; } catch { }
  try { S.cfg = await api('GET', '/api/config' + ((qc || S.lcol) ? '?college=' + encodeURIComponent(qc || S.lcol) : ''), null, { quiet: true }); if (!qc && S.cfg.unknownCollege) { S.cfg.unknownCollege = false; } } catch { }
  try { const me = await api('GET', '/api/me', null, { quiet: true }); CSRF = me.csrf; S.me = me.user; S.real = me.real; S.college = me.college; S.acting = !!me.acting; S.platform = !!me.platform; S.perms = me.perms || {}; S.mustChange = me.mustChange; if (!S.mustChange) await loadData(); }
  catch { S.me = null; }
  document.documentElement.classList.toggle('np', !!S.me && !isAdmin());
  stopStream(); if (S.me && isStaff() && !S.mustChange) startStream();
  S.view = ''; render(); window.scrollTo(0, 0);
  if (S.me && S.me.role === 'student' && !S.mustChange) { const ip = D.attempts.find(a => ['in-progress', 'lobby', 'ready'].includes(a.status)); if (ip) toast('You have an exam in progress — press Resume to continue.', 'warn'); }
}
boot();
})();
