'use strict';
/*
 * ProctorX code runner — compiles and runs student programs against test cases.
 * Zero dependencies. Two ways to use it:
 *   1. Embedded (development / demo): server.js require()s this file.
 *   2. Service (production, recommended): `node runner.js --serve` inside its own locked-down container
 *      (no internet, read-only filesystem, non-root user, memory/CPU/process caps — see docker-compose.yml).
 * Every run gets: a fresh temp folder, a wall-clock timeout, CPU/memory/process/file-size/open-file limits
 * (via prlimit), a clean environment, capped output, and no network when the kernel allows `unshare -rn`.
 */
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), http = require('node:http'), crypto = require('node:crypto');

const LANGS = {
  python: { label: 'Python 3', file: 'main.py', check: ['python3', '--version'], run: ['python3', '-I', '-B', 'main.py'], mem: 256 },
  javascript: { label: 'JavaScript (Node.js)', file: 'main.js', check: ['node', '--version'], run: [process.execPath, '--max-old-space-size=128', '--disallow-code-generation-from-strings', 'main.js'], mem: 0 },
  c: { label: 'C (gcc)', file: 'main.c', check: ['gcc', '--version'], compile: ['gcc', '-O2', '-std=c17', '-pipe', '-o', 'prog', 'main.c', '-lm'], run: ['./prog'], mem: 256 },
  cpp: { label: 'C++ (g++)', file: 'main.cpp', check: ['g++', '--version'], compile: ['g++', '-O2', '-std=c++17', '-pipe', '-o', 'prog', 'main.cpp'], run: ['./prog'], mem: 256 },
  java: { label: 'Java', file: 'Main.java', check: ['javac', '-version'], compile: ['javac', '-J-Xmx256m', '-encoding', 'UTF-8', 'Main.java'], run: ['java', '-Xmx128m', '-Xss16m', '-XX:+UseSerialGC', '-XX:TieredStopAtLevel=1', 'Main'], mem: 0 },
};
const has = cmd => { try { return spawnSync(cmd[0], cmd.slice(1), { timeout: 8000, env: cleanEnv() }).status === 0; } catch { return false; } };
const PRLIMIT = has(['prlimit', '--version']);
/* RLIMIT_NPROC counts every thread of the OS user, so it must leave room for the server's own threads when the runner is embedded */
const NPROC = Math.max(32, +process.env.RUNNER_NPROC || 256);
const DENY_NET = process.env.RUNNER_DENY_NET === '1';
const NET_RE = /\b(socket|urllib|http\.client|httpx|requests|aiohttp|ftplib|smtplib|telnetlib|asyncio\.open_connection|subprocess|os\.system|ctypes|require\s*\(\s*['"](?:node:)?(?:net|http|https|dgram|dns|tls|child_process|http2)['"]|fetch\s*\(|WebSocket|sys\/socket\.h|netdb\.h|arpa\/inet\.h|java\.net|ProcessBuilder|Runtime\.getRuntime|popen|system\s*\(|execv|fork\s*\()/;
const NET_ISOLATION = (() => { try { return spawnSync('unshare', ['-rn', 'true'], { timeout: 3000 }).status === 0; } catch { return false; } })();
const AVAILABLE = Object.fromEntries(Object.entries(LANGS).filter(([, l]) => has(l.check)).map(([k, l]) => [k, l.label]));
const TMP = process.env.RUNNER_TMP || path.join(os.tmpdir(), 'pxrun');
fs.mkdirSync(TMP, { recursive: true, mode: 0o700 });
const MAX_OUT = 64 * 1024, MAX_PAR = Math.max(1, Math.min(4, os.cpus().length));

function cleanEnv() { return { PATH: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', LANG: 'C.UTF-8', HOME: '/tmp' }; }
function wrap(cmd, memMB, cpuSec) {
  let c = cmd;
  if (NET_ISOLATION) c = ['unshare', '-rn', '--', ...c];
  if (PRLIMIT) c = ['prlimit', `--cpu=${cpuSec}`, `--nproc=${NPROC}`, '--fsize=2097152', '--nofile=64', '--core=0', ...(memMB ? [`--as=${memMB * 1024 * 1024}`] : []), '--', ...c];
  return c;
}
function exec(cmd, { cwd, input = '', timeoutMs = 3000, memMB = 256 }) {
  return new Promise(resolve => {
    const c = wrap(cmd, memMB, Math.ceil(timeoutMs / 1000) + 1);
    const t0 = Date.now(); let out = '', err = '', killed = false, truncated = false;
    let p;
    try { p = spawn(c[0], c.slice(1), { cwd, env: cleanEnv(), detached: true, stdio: ['pipe', 'pipe', 'pipe'] }); }
    catch (e) { return resolve({ status: 'error', stdout: '', stderr: String(e.message), ms: 0, code: -1 }); }
    const kill = () => { try { process.kill(-p.pid, 'SIGKILL'); } catch { try { p.kill('SIGKILL'); } catch { } } };
    const timer = setTimeout(() => { killed = true; kill(); }, timeoutMs);
    p.stdout.on('data', d => { if (out.length < MAX_OUT) out += d.toString('utf8'); else if (!truncated) { truncated = true; kill(); } });
    p.stderr.on('data', d => { if (err.length < 16384) err += d.toString('utf8'); });
    p.stdin.on('error', () => { });
    p.stdin.end(input);
    p.on('close', (code, signal) => {
      clearTimeout(timer); const ms = Date.now() - t0;
      let status = 'ok';
      if (killed) status = 'timeout'; else if (truncated) status = 'output-limit';
      else if (signal === 'SIGXCPU' || signal === 'SIGKILL' && ms >= timeoutMs) status = 'timeout';
      else if (signal || code !== 0) status = /MemoryError|bad_alloc|OutOfMemory|heap out of memory|Cannot allocate/i.test(err) ? 'memory' : 'runtime-error';
      resolve({ status, code, signal, stdout: out.slice(0, MAX_OUT), stderr: err.slice(0, 4000), ms });
    });
  });
}
const norm = s => String(s ?? '').replace(/\r\n/g, '\n').split('\n').map(l => l.replace(/\s+$/, '')).join('\n').replace(/\n+$/, '');
let active = 0; const waiting = [];
async function slot(fn) { if (active >= MAX_PAR) await new Promise(r => waiting.push(r)); active++; try { return await fn(); } finally { active--; const n = waiting.shift(); if (n) n(); } }

/* run({ lang, code, tests:[{input, output}], timeLimit }) → { compile:{ok, error}, results:[{status, ok, ms, stdout, stderr}], passed, total } */
async function run({ lang, code, tests = [], timeLimit = 2 }) {
  const L = LANGS[lang]; if (!L || !AVAILABLE[lang]) return { compile: { ok: false, error: `Language not available on this server: ${lang}` }, results: [], passed: 0, total: tests.length };
  code = String(code || ''); if (code.length > 50000) return { compile: { ok: false, error: 'Program is too long (50 KB limit).' }, results: [], passed: 0, total: tests.length };
  /* hosts that cannot isolate the network (e.g. free demo platforms) can refuse programs that reach for it */
  if (DENY_NET && !NET_ISOLATION && NET_RE.test(code)) return { compile: { ok: false, error: 'Network access is not allowed in programs on this server.' }, results: [], passed: 0, total: tests.length };
  return slot(async () => {
    const dir = fs.mkdtempSync(path.join(TMP, 'r-'));
    try {
      fs.writeFileSync(path.join(dir, L.file), code);
      if (L.compile) {
        const c = await exec(L.compile, { cwd: dir, timeoutMs: 15000, memMB: 0 });
        if (c.status !== 'ok') return { compile: { ok: false, error: (c.status === 'timeout' ? 'Compilation took too long.\n' : '') + (c.stderr || c.stdout).replace(new RegExp(dir.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '/?', 'g'), '').slice(0, 4000) }, results: [], passed: 0, total: tests.length };
      }
      const tl = Math.max(1, Math.min(10, Number(timeLimit) || 2)) * 1000 * (lang === 'java' ? 2 : 1);
      const results = [];
      for (const t of tests.slice(0, 30)) {
        const r = await exec(L.run, { cwd: dir, input: String(t.input ?? ''), timeoutMs: tl, memMB: L.mem });
        const ok = r.status === 'ok' && t.output != null && norm(r.stdout) === norm(t.output);
        results.push({ status: r.status === 'ok' && t.output != null && !ok ? 'wrong-answer' : r.status, ok, ms: r.ms, stdout: r.stdout.slice(0, 4000), stderr: r.stderr.slice(0, 1500) });
      }
      return { compile: { ok: true }, results, passed: results.filter(r => r.ok).length, total: results.length };
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}
const info = () => ({ languages: AVAILABLE, isolation: { prlimit: PRLIMIT, network: NET_ISOLATION } });
module.exports = { run, info, LANGS, AVAILABLE };

/* ---- service mode ---- */
if (require.main === module && process.argv.includes('--serve')) {
  const TOKEN = process.env.RUNNER_TOKEN || ''; const PORT = +process.env.RUNNER_PORT || 8090;
  if (TOKEN.length < 24) { console.error('Set RUNNER_TOKEN (24+ characters), shared with the main server.'); process.exit(1); }
  http.createServer((req, res) => {
    const send = (s, o) => { res.writeHead(s, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); };
    const tok = String(req.headers['x-runner-token'] || '');
    if (tok.length !== TOKEN.length || !crypto.timingSafeEqual(Buffer.from(tok), Buffer.from(TOKEN))) return send(401, { error: 'unauthorised' });
    if (req.method === 'GET' && req.url === '/info') return send(200, info());
    if (req.method !== 'POST' || req.url !== '/run') return send(404, { error: 'not found' });
    let body = ''; req.on('data', d => { body += d; if (body.length > 600e3) req.destroy(); });
    req.on('end', async () => { try { send(200, await run(JSON.parse(body))); } catch (e) { send(400, { error: 'bad request' }); } });
  }).listen(PORT, '0.0.0.0', () => console.log('ProctorX runner on', PORT, JSON.stringify(info())));
}
