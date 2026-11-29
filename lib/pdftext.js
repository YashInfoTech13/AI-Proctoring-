'use strict';
/* Best-effort PDF text extraction (text-based PDFs, e.g. "Save as PDF" from Word/LibreOffice/Google Docs).
   Handles FlateDecode streams, object streams, ToUnicode CMaps, Tj/TJ/'/" operators and line positioning.
   Scanned (image-only) PDFs have no text layer — the caller reports that clearly. */
const zlib = require('node:zlib');

function inflate(buf) {
  try { return zlib.inflateSync(buf, { maxOutputLength: 30e6 }); } catch {}
  try { return zlib.inflateRawSync(buf.subarray(2), { maxOutputLength: 30e6 }); } catch {}
  try { return zlib.inflateSync(buf, { finishFlush: zlib.constants.Z_SYNC_FLUSH, maxOutputLength: 30e6 }); } catch {}
  return null;
}

function parseObjects(pdf) {
  const s = pdf.toString('latin1'); const objs = new Map();
  const re = /(\d+)\s+(\d+)\s+obj\b/g; let m;
  while ((m = re.exec(s))) {
    const start = m.index + m[0].length; const end = s.indexOf('endobj', start); if (end < 0) break;
    const body = s.slice(start, end); let dict = body, stream = null;
    const si = body.indexOf('stream');
    if (si >= 0 && /^\s*<</.test(body)) {
      dict = body.slice(0, si); let ds = si + 6; if (body[ds] === '\r') ds++; if (body[ds] === '\n') ds++;
      let de = body.lastIndexOf('endstream'); if (de < 0) de = body.length;
      const abs = start + ds; let raw = pdf.subarray(abs, start + de);
      const lm = dict.match(/\/Length\s+(\d+)\b(?!\s+\d+\s+R)/); if (lm && +lm[1] <= raw.length) raw = raw.subarray(0, +lm[1]);
      stream = /\/FlateDecode/.test(dict) ? inflate(raw) : (/\/Filter/.test(dict) ? null : raw);
    }
    objs.set(+m[1], { dict, stream }); re.lastIndex = end;
  }
  // object streams (PDF 1.5+)
  for (const [, o] of [...objs]) {
    if (!/\/Type\s*\/ObjStm/.test(o.dict) || !o.stream) continue;
    const n = +(o.dict.match(/\/N\s+(\d+)/) || [])[1], first = +(o.dict.match(/\/First\s+(\d+)/) || [])[1];
    const t = o.stream.toString('latin1'); const hdr = t.slice(0, first).trim().split(/\s+/).map(Number);
    for (let i = 0; i < n; i++) { const num = hdr[i * 2], off = hdr[i * 2 + 1], next = i + 1 < n ? hdr[i * 2 + 3] : t.length - first; if (!objs.has(num)) objs.set(num, { dict: t.slice(first + off, first + next), stream: null }); }
  }
  return objs;
}

function parseCMap(t) {
  const map = new Map(); let bytes = 2;
  const cs = t.match(/begincodespacerange\s*<([0-9a-f]+)>/i); if (cs) bytes = cs[1].length / 2;
  const hex2str = h => { let r = ''; for (let i = 0; i + 3 < h.length + 1; i += 4) r += String.fromCharCode(parseInt(h.slice(i, i + 4), 16)); return r; };
  for (const sec of t.matchAll(/beginbfchar([\s\S]*?)endbfchar/g)) for (const m of sec[1].matchAll(/<([0-9a-f]+)>\s*<([0-9a-f]*)>/gi)) map.set(parseInt(m[1], 16), hex2str(m[2]));
  for (const sec of t.matchAll(/beginbfrange([\s\S]*?)endbfrange/g)) {
    for (const m of sec[1].matchAll(/<([0-9a-f]+)>\s*<([0-9a-f]+)>\s*(<[0-9a-f]+>|\[[^\]]*\])/gi)) {
      const lo = parseInt(m[1], 16), hi = parseInt(m[2], 16); if (hi - lo > 65535) continue;
      if (m[3][0] === '[') { const arr = [...m[3].matchAll(/<([0-9a-f]+)>/gi)].map(x => hex2str(x[1])); for (let c = lo; c <= hi; c++) map.set(c, arr[c - lo] ?? ''); }
      else { const base = m[3].slice(1, -1); const head = base.slice(0, -4), tail = parseInt(base.slice(-4), 16); for (let c = lo; c <= hi; c++) map.set(c, hex2str(head) + String.fromCharCode(tail + c - lo)); }
    }
  }
  return { map, bytes };
}

const WIN = { 0x91: '‘', 0x92: '’', 0x93: '“', 0x94: '”', 0x95: '•', 0x96: '–', 0x97: '—', 0x85: '…' };
function decodeLiteral(str) {
  let out = []; for (let i = 0; i < str.length; i++) {
    const c = str[i]; if (c !== '\\') { out.push(str.charCodeAt(i)); continue; }
    const n = str[++i]; const esc = { n: 10, r: 13, t: 9, b: 8, f: 12, '(': 40, ')': 41, '\\': 92 };
    if (n in esc) out.push(esc[n]); else if (/[0-7]/.test(n)) { let o = n; while (o.length < 3 && /[0-7]/.test(str[i + 1])) o += str[++i]; out.push(parseInt(o, 8) & 255); } else if (n === '\r' || n === '\n') { if (n === '\r' && str[i + 1] === '\n') i++; } else out.push(n.charCodeAt(0));
  }
  return out;
}

function extractText(buf) {
  if (buf.toString('latin1', 0, 5) !== '%PDF-') throw new Error('Not a PDF file.');
  if (/\/Encrypt\s/.test(buf.toString('latin1'))) throw new Error('This PDF is password-protected/encrypted. Save it again without a password.');
  const objs = parseObjects(buf); const get = ref => objs.get(ref);
  const cmapOf = new Map(); // font obj num → cmap
  const fontCMap = num => {
    if (cmapOf.has(num)) return cmapOf.get(num); let cm = null; const f = get(num);
    const tu = f && f.dict.match(/\/ToUnicode\s+(\d+)\s+0\s+R/); if (tu) { const o = get(+tu[1]); if (o && o.stream) cm = parseCMap(o.stream.toString('latin1')); }
    cmapOf.set(num, cm); return cm;
  };
  const resolveDict = (d, key) => { const m = d.match(new RegExp('/' + key + '\\s+(\\d+)\\s+0\\s+R')); if (m) return (get(+m[1]) || {}).dict || ''; const i = d.indexOf('/' + key); if (i < 0) return ''; let p = d.indexOf('<<', i), depth = 0, j = p; for (; j < d.length; j++) { if (d.startsWith('<<', j)) { depth++; j++; } else if (d.startsWith('>>', j)) { depth--; j++; if (!depth) break; } } return p < 0 ? '' : d.slice(p, j + 1); };
  // pages in order
  const pages = []; const catalog = [...objs.values()].find(o => /\/Type\s*\/Catalog/.test(o.dict));
  const walk = (num, inherited, depth = 0) => { const o = get(num); if (!o || depth > 50) return; const res = /\/Resources/.test(o.dict) ? resolveDict(o.dict, 'Resources') : inherited; if (/\/Type\s*\/Pages/.test(o.dict)) { const kids = (o.dict.match(/\/Kids\s*\[([^\]]*)\]/) || [])[1] || ''; for (const k of kids.matchAll(/(\d+)\s+0\s+R/g)) walk(+k[1], res, depth + 1); } else if (/\/Type\s*\/Page\b/.test(o.dict)) pages.push({ o, res }); };
  if (catalog) { const pr = catalog.dict.match(/\/Pages\s+(\d+)\s+0\s+R/); if (pr) walk(+pr[1], ''); }
  if (!pages.length) for (const o of objs.values()) if (/\/Type\s*\/Page\b/.test(o.dict)) pages.push({ o, res: resolveDict(o.dict, 'Resources') });
  const lines = [];
  for (const { o, res } of pages) {
    const fontsDict = resolveDict(res || '', 'Font'); const fonts = {};
    for (const m of fontsDict.matchAll(/\/([^\s/<>\[\]()]+)\s+(\d+)\s+0\s+R/g)) fonts[m[1]] = +m[2];
    const cref = o.dict.match(/\/Contents\s*(\[[^\]]*\]|\d+\s+0\s+R)/); if (!cref) continue;
    const parts = [...cref[1].matchAll(/(\d+)\s+0\s+R/g)].map(x => get(+x[1])).filter(x => x && x.stream);
    const content = Buffer.concat(parts.map(p => p.stream)).toString('latin1');
    let cm = null, line = '', lastY = null, curY = 0;
    const emit = () => { if (line.trim()) lines.push(line.replace(/\s+$/, '')); line = ''; };
    const decode = (codes, isHex) => {
      if (cm) { let r = ''; const b = cm.bytes; for (let i = 0; i + b <= codes.length; i += b) { let c = 0; for (let k = 0; k < b; k++) c = c * 256 + codes[i + k]; r += cm.map.has(c) ? cm.map.get(c) : (b === 1 ? String.fromCharCode(c) : ''); } return r; }
      return codes.map(c => WIN[c] || String.fromCharCode(c)).join('');
    };
    const hexCodes = h => { h = h.replace(/\s+/g, ''); if (h.length % 2) h += '0'; const a = []; for (let i = 0; i < h.length; i += 2) a.push(parseInt(h.slice(i, i + 2), 16)); return a; };
    const tok = /\/([^\s/<>\[\]()]+)\s+[\d.]+\s+Tf|\((?:\\[\s\S]|[^\\)])*\)|<[0-9a-fA-F\s]*>|\[|\]|(-?[\d.]+)\s+(-?[\d.]+)\s+(Td|TD)|(-?[\d.]+\s+){5}(-?[\d.]+)\s+Tm|T\*|BT|ET|Tj|TJ|'|"|-?\d*\.?\d+/g;
    let m, inArr = false, pend = '';
    // handle nested parens in literals by a small manual scanner when needed
    while ((m = tok.exec(content))) {
      const t = m[0];
      if (m[1]) { cm = fonts[m[1]] != null ? fontCMap(fonts[m[1]]) : null; continue; }
      if (t[0] === '(') { pend += decode(decodeLiteral(t.slice(1, -1)), false); continue; }
      if (t[0] === '<') { pend += decode(hexCodes(t.slice(1, -1)), true); continue; }
      if (t === '[') { inArr = true; continue; }
      if (t === ']') { inArr = false; continue; }
      if (inArr && /^-?\d*\.?\d+$/.test(t)) { if (+t < -200) pend += ' '; continue; }
      if (t === 'Tj' || t === 'TJ') { line += pend; pend = ''; continue; }
      if (t === "'" || t === '"') { emit(); line += pend; pend = ''; continue; }
      if (m[4]) { const dy = +m[3]; if (Math.abs(dy) > 1) emit(); else if (+m[2] > 1 && line && !/\s$/.test(line)) line += ' '; continue; }
      if (m[6] != null) { const y = +m[6]; if (lastY != null && Math.abs(y - lastY) > 1) emit(); else if (line && !/\s$/.test(line)) line += ' '; lastY = y; curY = y; continue; }
      if (t === 'T*') { emit(); continue; }
      if (t === 'ET') { line += pend; pend = ''; continue; }
    }
    emit();
  }
  return lines.map(l => l.replace(/\u0000/g, '').replace(/[ \t]+/g, ' '));
}
module.exports = { extractText };
